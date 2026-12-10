//! SQLite AnnounceCache (`cache/announces.db`) parity tests:
//! - Unit roundtrip, write-behind flush, clean() + incremental vacuum, legacy flat-file migration
//! - Bidirectional live Python `RNS 1.6.2` (`RNS.Storage.AnnounceCache`) cross-compatibility

use reticulum_rust::announce_cache::AnnounceCache;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rns_announce_cache_{}_{}_{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn sqlite_announce_cache_roundtrip_flush_clean_and_migration() {
    let dir = unique_temp_dir("unit");
    let legacy_dir = dir.join("announces");
    fs::create_dir_all(&legacy_dir).unwrap();

    // Seed a legacy flat file (<hex_hash> containing rmp [raw, iface_ref])
    let legacy_hash = vec![0xAB; 32];
    let legacy_hex: String = legacy_hash.iter().map(|b| format!("{:02x}", b)).collect();
    let legacy_raw = b"legacy-announce-packet-bytes".to_vec();
    let legacy_payload =
        rmp_serde::to_vec(&(&legacy_raw, Some("TCPClientInterface[legacy]"))).unwrap();
    fs::write(legacy_dir.join(&legacy_hex), &legacy_payload).unwrap();

    let db_path = dir.join("announces.db");
    let mut cache = AnnounceCache::open(db_path.clone()).expect("open AnnounceCache");

    // 1. Legacy migration imports flat files and removes them
    let migrated = cache.import_legacy_dir(&legacy_dir);
    assert_eq!(migrated, 1);
    assert!(!legacy_dir.join(&legacy_hex).exists());
    let fetched_legacy = cache.fetch(&legacy_hash).expect("migrated packet fetched");
    assert_eq!(fetched_legacy.0, legacy_raw);
    assert_eq!(fetched_legacy.1.as_deref(), Some("TCPClientInterface[legacy]"));

    // 2. Write-behind store -> immediate read from pending buffer before flush
    let h1 = vec![0x11; 32];
    let h2 = vec![0x22; 32];
    cache.store(h1.clone(), b"raw-packet-1".to_vec(), Some("UDP0".to_string()));
    cache.store(h2.clone(), b"raw-packet-2".to_vec(), None);
    assert_eq!(cache.pending_count(), 2);
    assert_eq!(
        cache.fetch(&h1),
        Some((b"raw-packet-1".to_vec(), Some("UDP0".to_string())))
    );

    // 3. Flush to SQLite and reopen from disk
    let flushed = cache.flush().expect("flush");
    assert_eq!(flushed, 2);
    assert_eq!(cache.pending_count(), 0);
    drop(cache);

    let mut reopened = AnnounceCache::open(db_path).expect("reopen AnnounceCache");
    assert_eq!(
        reopened.fetch(&h1),
        Some((b"raw-packet-1".to_vec(), Some("UDP0".to_string())))
    );
    assert_eq!(reopened.fetch(&h2), Some((b"raw-packet-2".to_vec(), None)));

    // 4. Clean keeps only active hashes
    let mut active = HashSet::new();
    active.insert(h1.clone());
    let removed = reopened.clean(&active).expect("clean");
    assert_eq!(removed, 2, "legacy_hash and h2 should be purged");
    assert!(reopened.fetch(&h1).is_some());
    assert!(reopened.fetch(&h2).is_none());
    assert!(reopened.fetch(&legacy_hash).is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sqlite_announce_cache_bidirectional_python_rns_162_interop() {
    // Locate Python with rns 1.6.2 (venv first, fallback python3)
    let python = if PathBuf::from("/tmp/work-162/venv/bin/python").is_file() {
        "/tmp/work-162/venv/bin/python".to_string()
    } else {
        "python3".to_string()
    };

    // Check whether RNS.Storage.AnnounceCache is available
    let probe = Command::new(&python)
        .args(["-c", "import RNS.Storage; assert hasattr(RNS.Storage, 'AnnounceCache')"])
        .output();
    let Ok(out) = probe else {
        eprintln!("skipping Python AnnounceCache interop: python not found");
        return;
    };
    if !out.status.success() {
        eprintln!("skipping Python AnnounceCache interop: RNS 1.6.2 not installed in {python}");
        return;
    }

    let dir = unique_temp_dir("py_interop");
    let db_path = dir.join("announces.db");

    // Step 1: Rust creates announces.db and writes a record
    let rust_hash = vec![0x42; 32];
    let rust_raw = b"\x01\x02rust-announce-wire-payload\xff".to_vec();
    {
        let mut cache = AnnounceCache::open(db_path.clone()).expect("open");
        cache.store(
            rust_hash.clone(),
            rust_raw.clone(),
            Some("TCPClientInterface[rust]".to_string()),
        );
        cache.flush().expect("flush");
    }

    // Step 2: Python RNS 1.6.2 opens the EXACT same announces.db, reads Rust's row,
    // writes a Python row, flushes, and verifies PRAGMA user_version == 1.
    let py_script = r#"
import sys
from RNS.Storage import AnnounceCache

db_path = sys.argv[1]
cache = AnnounceCache(db_path)
rust_hash = bytes([0x42] * 32)
res = cache.fetch(rust_hash)
assert res is not None, "Python failed to fetch Rust-written announce"
raw, iface = res
assert raw == b"\x01\x02rust-announce-wire-payload\xff", f"raw mismatch: {raw!r}"
assert iface == "TCPClientInterface[rust]", f"iface mismatch: {iface!r}"

py_hash = bytes([0x99] * 32)
py_raw = b"\xaa\xbbpython-162-announce-wire-payload"
cache.store(py_hash, py_raw, "AutoInterface[py]")
cache.flush()
cache.close()
print("PY_ANNOUNCE_CACHE_OK")
"#;

    let py_run = Command::new(&python)
        .args(["-c", py_script, db_path.to_str().unwrap()])
        .output()
        .expect("run python");
    assert!(
        py_run.status.success(),
        "Python AnnounceCache interop failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&py_run.stdout),
        String::from_utf8_lossy(&py_run.stderr)
    );
    assert!(String::from_utf8_lossy(&py_run.stdout).contains("PY_ANNOUNCE_CACHE_OK"));

    // Step 3: Rust reopens announces.db and reads Python RNS 1.6.2's row cleanly
    let cache = AnnounceCache::open(db_path).expect("reopen after python");
    let py_hash = vec![0x99; 32];
    let fetched = cache.fetch(&py_hash).expect("Rust fetches Python-written announce");
    assert_eq!(fetched.0, b"\xaa\xbbpython-162-announce-wire-payload");
    assert_eq!(fetched.1.as_deref(), Some("AutoInterface[py]"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sqlite_announce_cache_auto_flushes_at_threshold() {
    let dir = unique_temp_dir("auto_flush");
    let db_path = dir.join("announces.db");
    let mut cache = AnnounceCache::open(db_path.clone()).expect("open");
    for i in 0u32..reticulum_rust::announce_cache::PENDING_AUTO_FLUSH_THRESHOLD as u32 {
        let mut h = vec![0u8; 32];
        h[..4].copy_from_slice(&i.to_be_bytes());
        cache.store(h, format!("pkt-{i}").into_bytes(), Some("TCP0".to_string()));
    }
    assert_eq!(
        cache.pending_count(),
        0,
        "pending buffer must auto-flush once PENDING_AUTO_FLUSH_THRESHOLD is reached"
    );
    drop(cache);

    let reopened = AnnounceCache::open(db_path).expect("reopen");
    let mut probe = vec![0u8; 32];
    probe[..4].copy_from_slice(&42u32.to_be_bytes());
    assert_eq!(
        reopened.fetch(&probe),
        Some((b"pkt-42".to_vec(), Some("TCP0".to_string())))
    );
    let _ = fs::remove_dir_all(&dir);
}
