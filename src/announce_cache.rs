//! Write-behind SQLite announce cache (`cache/announces.db`), bit-for-bit
//! schema-compatible with upstream `markqvist/Reticulum` v1.6.2
//! (`RNS/Storage.py::AnnounceCache`) and `rsReticulum`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use once_cell::sync::Lazy;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;

pub const DB_FILE: &str = "announces.db";
pub const PENDING_AUTO_FLUSH_THRESHOLD: usize = 128;
const CURRENT_VERSION: i64 = 1;
const BATCH_CHUNK: usize = 4096;

#[derive(Deserialize)]
struct LegacyRustCachedPacket {
    raw: Vec<u8>,
    interface_name: Option<String>,
}

struct PendingEntry {
    received: f64,
    raw: Vec<u8>,
    interface_reference: Option<String>,
}

pub struct AnnounceCache {
    db_path: PathBuf,
    conn: Connection,
    pending: HashMap<Vec<u8>, PendingEntry>,
}

impl AnnounceCache {
    pub fn open(db_path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create cache dir: {e}"))?;
        }
        let conn = Connection::open(&db_path).map_err(|e| format!("open announces.db: {e}"))?;
        configure_connection(&conn)?;
        ensure_schema(&conn)?;
        Ok(Self {
            db_path,
            conn,
            pending: HashMap::new(),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn store(
        &mut self,
        packet_hash: Vec<u8>,
        raw: Vec<u8>,
        interface_reference: Option<String>,
    ) {
        self.pending.insert(
            packet_hash,
            PendingEntry {
                received: now_secs(),
                raw,
                interface_reference,
            },
        );
        if self.pending.len() >= PENDING_AUTO_FLUSH_THRESHOLD {
            let _ = self.flush();
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn fetch(&self, packet_hash: &[u8]) -> Option<(Vec<u8>, Option<String>)> {
        if let Some(entry) = self.pending.get(packet_hash) {
            return Some((entry.raw.clone(), entry.interface_reference.clone()));
        }
        self.conn
            .query_row(
                "SELECT raw, interface_reference FROM cached_announces WHERE packet_hash = ?1",
                params![packet_hash],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn flush(&mut self) -> Result<usize, String> {
        if self.pending.is_empty() {
            return Ok(0);
        }
        let drained: Vec<(Vec<u8>, PendingEntry)> = self.pending.drain().collect();
        let count = drained.len();

        let write_result = (|| -> Result<(), rusqlite::Error> {
            let tx = self.conn.transaction()?;
            {
                let mut stmt = tx.prepare_cached(
                    "INSERT INTO cached_announces (packet_hash, received, raw, interface_reference) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT(packet_hash) DO UPDATE SET \
                       received = excluded.received, \
                       raw = excluded.raw, \
                       interface_reference = excluded.interface_reference",
                )?;
                for chunk in drained.chunks(BATCH_CHUNK) {
                    for (hash, entry) in chunk {
                        stmt.execute(params![
                            hash.as_slice(),
                            entry.received,
                            entry.raw.as_slice(),
                            entry.interface_reference.as_deref(),
                        ])?;
                    }
                }
            }
            tx.commit()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            for (hash, entry) in drained {
                self.pending.entry(hash).or_insert(entry);
            }
            return Err(format!("flush announces.db: {err}"));
        }
        Ok(count)
    }

    pub fn clean(&mut self, active_hashes: &HashSet<Vec<u8>>) -> Result<usize, String> {
        self.flush()?;

        let removed = (|| -> Result<usize, rusqlite::Error> {
            let tx = self.conn.transaction()?;
            tx.execute_batch(
                "DROP TABLE IF EXISTS temp.active_announces; \
                 CREATE TEMP TABLE active_announces (packet_hash BLOB PRIMARY KEY);",
            )?;
            {
                let mut ins = tx.prepare_cached(
                    "INSERT OR IGNORE INTO temp.active_announces (packet_hash) VALUES (?1)",
                )?;
                for hash in active_hashes {
                    ins.execute(params![hash.as_slice()])?;
                }
            }
            let deleted = tx.execute(
                "DELETE FROM cached_announces \
                 WHERE packet_hash NOT IN (SELECT packet_hash FROM temp.active_announces)",
                [],
            )?;
            tx.commit()?;
            Ok(deleted)
        })()
        .map_err(|e| format!("clean announces.db: {e}"))?;

        if removed > 0 {
            let _ = self.conn.execute_batch("PRAGMA incremental_vacuum;");
        }
        Ok(removed)
    }

    pub fn import_legacy_dir(&mut self, dir_path: &Path) -> usize {
        let Ok(entries) = fs::read_dir(dir_path) else {
            return 0;
        };
        let mut imported = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let Ok(packet_hash) = decode_hex(name) else {
                continue;
            };
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            if let Some((raw, iface)) = decode_legacy_announce_blob(&bytes) {
                self.store(packet_hash, raw, iface);
                let _ = fs::remove_file(&path);
                imported += 1;
            }
        }
        if imported > 0 {
            let _ = self.flush();
        }
        imported
    }
}

fn configure_connection(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA journal_size_limit = 8388608;
         PRAGMA cache_size = -1024;
         PRAGMA busy_timeout = 5000;",
    )
    .map_err(|e| format!("configure announces.db pragmas: {e}"))
}

fn ensure_schema(conn: &Connection) -> Result<(), String> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|e| format!("read announces.db user_version: {e}"))?;
    if version > CURRENT_VERSION {
        return Err(format!(
            "announces.db user_version {version} is newer than supported {CURRENT_VERSION}"
        ));
    }
    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS cached_announces (
             packet_hash         BLOB PRIMARY KEY,
             received            REAL NOT NULL,
             raw                 BLOB NOT NULL,
             interface_reference TEXT
         );
         PRAGMA user_version = {CURRENT_VERSION};"
    ))
    .map_err(|e| format!("init announces.db schema: {e}"))
}

fn decode_legacy_announce_blob(bytes: &[u8]) -> Option<(Vec<u8>, Option<String>)> {
    if let Ok(entry) = rmp_serde::from_slice::<LegacyRustCachedPacket>(bytes) {
        return Some((entry.raw, entry.interface_name));
    }
    if let Ok(rmpv::Value::Array(items)) = rmpv::decode::read_value(&mut &bytes[..]) {
        if let Some(rmpv::Value::Binary(raw)) = items.first() {
            let iface = items.get(1).and_then(|v| v.as_str().map(str::to_string));
            return Some((raw.clone(), iface));
        }
    }
    None
}

fn decode_hex(s: &str) -> Result<Vec<u8>, ()> {
    if !s.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).ok_or(())?;
        let lo = (b[i + 1] as char).to_digit(16).ok_or(())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

struct GlobalAnnounceCache {
    cache: Option<AnnounceCache>,
}

static GLOBAL_ANNOUNCE_CACHE: Lazy<Mutex<GlobalAnnounceCache>> =
    Lazy::new(|| Mutex::new(GlobalAnnounceCache { cache: None }));

fn with_global_cache<T>(f: impl FnOnce(&mut AnnounceCache) -> T) -> Option<T> {
    let db_path = crate::reticulum::cache_path().join(DB_FILE);
    let legacy_dir = crate::reticulum::cache_path().join("announces");
    let mut guard = GLOBAL_ANNOUNCE_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let needs_open = guard
        .cache
        .as_ref()
        .is_none_or(|c| c.db_path() != db_path.as_path());
    if needs_open {
        if let Some(prev) = guard.cache.as_mut() {
            let _ = prev.flush();
        }
        match AnnounceCache::open(db_path) {
            Ok(mut opened) => {
                if legacy_dir.is_dir() {
                    opened.import_legacy_dir(&legacy_dir);
                }
                guard.cache = Some(opened);
            }
            Err(e) => {
                crate::log(
                    format!("Could not open SQLite announce cache: {e}"),
                    crate::LOG_WARNING,
                    false,
                    false,
                );
                guard.cache = None;
                return None;
            }
        }
    }
    guard.cache.as_mut().map(f)
}

pub fn store_announce(packet_hash: Vec<u8>, raw: Vec<u8>, interface_reference: Option<String>) {
    let _ = with_global_cache(|c| c.store(packet_hash, raw, interface_reference));
}

pub fn fetch_announce(packet_hash: &[u8]) -> Option<(Vec<u8>, Option<String>)> {
    with_global_cache(|c| c.fetch(packet_hash)).flatten()
}

pub fn flush_announces() -> usize {
    with_global_cache(|c| c.flush().unwrap_or(0)).unwrap_or(0)
}

pub fn clean_announces(active_hashes: &HashSet<Vec<u8>>) -> usize {
    with_global_cache(|c| c.clean(active_hashes).unwrap_or(0)).unwrap_or(0)
}
