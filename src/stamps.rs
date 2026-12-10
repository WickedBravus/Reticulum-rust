//! Universal Reticulum 1.6.2 Stamp engine (`RNS/Stamps.py` parity).
//!
//! Implements bit-for-bit wire and mathematical parity with upstream
//! `markqvist/Reticulum` v1.6.2:
//! - Fractional stamp costs (`0.0..=100.0`, 8-bit fixed-point `COST_FP = 256`)
//! - Authoritative 256-entry mantissa table (`TAB`, verified against
//!   `TAB_DIGEST` and `PRM_DIGEST`)
//! - Stack-only 256-bit target derivation and scoring (zero heap allocations)
//! - Universal workblock expansion (`WORKBLOCK_EXPAND_ROUNDS = 0` default,
//!   legacy HKDF-SHA256 expansion for `expand_rounds > 0`)
//! - Zero-allocation parallel stamp and stamped-X25519-key generation with
//!   `Sha256` prefix-state cloning, cooperative `AtomicBool` cancellation,
//!   timeout enforcement, and scoped thread joining (zero leaked threads)
//! - Atomic `.dstamp` persistence for destination stamps

use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use once_cell::sync::Lazy;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519PrivateKey};

pub const WORKBLOCK_EXPAND_CHUNK: usize = 256;
pub const WORKBLOCK_EXPAND_ROUNDS: usize = 0;
pub const STAMP_SIZE: usize = 32;
pub const DESTINATION_STAMP_SIZE: usize = 14;
pub const STOP_CHECK_INTERVAL: u64 = 64;
pub const POOLING_THRESHOLD_COST: f64 = 14.0;
pub const KEYSTAMP_POOLING_THRESHOLD: f64 = 10.0;

pub const MODE_STAMP: u8 = 0x00;
pub const MODE_KEYSTAMP: u8 = 0x01;

pub const MANTISSA_BITS: u32 = 33;
pub const COST_FP_BITS: u32 = 8;
pub const COST_FP: u32 = 1 << COST_FP_BITS;
pub const STAMP_COST_CAP: u32 = 100;

pub const TAB_DIGEST: &str =
    "55ba3ce1df224895b0dfdc102eb4359fc2f5a7efefee68df0cc90c8a8ac24f48";
pub const PRM_DIGEST: &str =
    "21436fc98e76a12cad7c52ebeb6ab76c2ae93b4cd768949df7fdd4e2f98c378d";

pub const DESTINATION_STAMP_EXTENSION: &str = ".dstamp";
pub const STAMP_FILE_VERSION: u8 = 1;

static MAX_WORKERS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_STAMP_WORKERS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_JOBS: once_cell::sync::Lazy<Mutex<HashMap<Vec<u8>, Arc<AtomicBool>>>> =
    once_cell::sync::Lazy::new(|| Mutex::new(HashMap::new()));

type KeyStampResult = ([u8; 32], [u8; 32], f64);

/// Authoritative 256-entry fixed-point stamp target mantissa table from
/// `RNS/Stamps.py` (v1.6.2, commit `88bbf93`).
/// `TAB[f] = floor(2^33 * 2^(f/256))`, `f = 0..255`.
pub const TAB: [u64; 256] = [
    0x200000000, 0x201635f4b, 0x202c7b53f, 0x2042d0287, 0x2059347ce, 0x206fa85c2,
    0x20862bd0d, 0x209cbee5e, 0x20b361a62, 0x20ca141c7, 0x20e0d653b, 0x20f7a856e,
    0x210e8a30e, 0x21257becc, 0x213c7d958, 0x21538f363, 0x216ab0d9f, 0x2181e28bc,
    0x21992456e, 0x21b076467, 0x21c7d865a, 0x21df4abfb, 0x21f6cd5ff, 0x220e6051a,
    0x222603a02, 0x223db756b, 0x22557b80d, 0x226d5029e, 0x2285355d5, 0x229d2b269,
    0x22b531914, 0x22cd48a8e, 0x22e57078f, 0x22fda90d2, 0x2315f2711, 0x232e4cb06,
    0x2346b7d6d, 0x235f33f02, 0x2377c1080, 0x23905f2a5, 0x23a90e62d, 0x23c1cebd6,
    0x23daa045f, 0x23f383087, 0x240c7710c, 0x24257c6af, 0x243e9322f, 0x2457bb44f,
    0x2470f4dce, 0x248a3ff70, 0x24a39c9f6, 0x24bd0ae23, 0x24d68acbc, 0x24f01c683,
    0x2509bfc3e, 0x252374eb2, 0x253d3bea3, 0x255714cda, 0x2570ffa1b, 0x258afc72e,
    0x25a50b4dc, 0x25bf2c3ec, 0x25d95f527, 0x25f3a4957, 0x260dfc146, 0x262865dbd,
    0x2642e1f89, 0x265d70775, 0x26781164c, 0x2692c4cdc, 0x26ad8abf2, 0x26c86345b,
    0x26e34e6e7, 0x26fe4c463, 0x27195cda0, 0x27348036e, 0x274fb669c, 0x276aff7fd,
    0x27865b862, 0x27a1ca89d, 0x27bd4c982, 0x27d8e1be3, 0x27f48a095, 0x28104586c,
    0x282c1443e, 0x2847f64e1, 0x2863ebb2a, 0x287ff47f0, 0x289c10c0c, 0x28b840854,
    0x28d483da3, 0x28f0dacd1, 0x290d456b8, 0x2929c3c32, 0x294655e1a, 0x2962fbd4d,
    0x297fb5aa6, 0x299c83702, 0x29b96533f, 0x29d65b03b, 0x29f364ed3, 0x2a1082fe8,
    0x2a2db5459, 0x2a4afbd07, 0x2a6856ad3, 0x2a85c5e9e, 0x2aa34994b, 0x2ac0e1bbd,
    0x2ade8e6d6, 0x2afc4fb7c, 0x2b1a25a92, 0x2b38104ff, 0x2b560fba9, 0x2b7423f75,
    0x2b924d14b, 0x2bb08b213, 0x2bcede2b5, 0x2bed4641b, 0x2c0bc372e, 0x2c2a55cd9,
    0x2c48fd607, 0x2c67ba3a3, 0x2c868c699, 0x2ca573fd7, 0x2cc47104a, 0x2ce3838e1,
    0x2d02aba89, 0x2d21e9633, 0x2d413cccf, 0x2d60a5f4e, 0x2d8024ea1, 0x2d9fb9bba,
    0x2dbf6478c, 0x2ddf2530b, 0x2dfefbf2a, 0x2e1ee8cde, 0x2e3eebd1d, 0x2e5f050dd,
    0x2e7f34914, 0x2e9f7a6ba, 0x2ebfd6ac8, 0x2ee049635, 0x2f00d29fb, 0x2f2172715,
    0x2f4228e7d, 0x2f62f612e, 0x2f83da026, 0x2fa4d4c5f, 0x2fc5e66d9, 0x2fe70f092,
    0x30084ea87, 0x3029a55ba, 0x304b13329, 0x306c983d7, 0x308e348c4, 0x30afe82f3,
    0x30d1b3368, 0x30f395b26, 0x31158fb31, 0x3137a148f, 0x3159ca845, 0x317c0b75a,
    0x319e642d6, 0x31c0d4bc1, 0x31e35d322, 0x3205fda05, 0x3228b6172, 0x324b86a75,
    0x326e6f619, 0x32917056b, 0x32b489979, 0x32d7bb34e, 0x32fb053fb, 0x331e67c8f,
    0x3341e2e19, 0x3365769aa, 0x338923054, 0x33ace8329, 0x33d0c633c, 0x33f4bd1a0,
    0x3418ccf6b, 0x343cf5db1, 0x346137d89, 0x348593008, 0x34aa07647, 0x34ce9515e,
    0x34f33c266, 0x3517fca78, 0x353cd6aaf, 0x3561ca426, 0x3586d77fa, 0x35abfe747,
    0x35d13f32b, 0x35f699cc4, 0x361c0e531, 0x36419cd93, 0x366745709, 0x368d082b6,
    0x36b2e51bc, 0x36d8dc53e, 0x36feede5f, 0x372519e44, 0x374b60614, 0x3771c16f3,
    0x37983d209, 0x37bed387e, 0x37e584b7a, 0x380c50c28, 0x383337bb0, 0x385a39b3f,
    0x388156bff, 0x38a88ef1f, 0x38cfe25ca, 0x38f751131, 0x391edb280, 0x394680aea,
    0x396e41b9d, 0x39961e5cd, 0x39be16aab, 0x39e62ab6b, 0x3a0e5a940, 0x3a36a6561,
    0x3a5f0e101, 0x3a8791d59, 0x3ab031b9f, 0x3ad8edd0c, 0x3b01c62d9, 0x3b2abae3f,
    0x3b53cc07b, 0x3b7cf9ac7, 0x3ba643e60, 0x3bcfaac83, 0x3bf92e66f, 0x3c22ced63,
    0x3c4c8c29e, 0x3c7666762, 0x3ca05dcf1, 0x3cca7248c, 0x3cf4a3f78, 0x3d1ef2ef9,
    0x3d495f454, 0x3d73e90cf, 0x3d9e905b1, 0x3dc955443, 0x3df437dcc, 0x3e1f38396,
    0x3e4a566ed, 0x3e759291b, 0x3ea0ecb6d, 0x3ecc64f31, 0x3ef7fb5b3, 0x3f23b0044,
    0x3f4f83033, 0x3f7b746d2, 0x3fa784571, 0x3fd3b2d65,
];

/// Stack-allocated 256-bit stamp target threshold.
/// When `all_pass` is true (`fp == 0`, target `== 2^256`), every 256-bit hash passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target256 {
    pub bytes: [u8; 32],
    pub all_pass: bool,
}

impl Target256 {
    #[inline(always)]
    pub fn matches(&self, hash: &[u8; 32]) -> bool {
        self.all_pass || *hash <= self.bytes
    }
}

/// Set maximum worker threads for parallel stamp generation (0 = auto).
pub fn set_max_workers(max_workers: Option<usize>) {
    MAX_WORKERS.store(max_workers.unwrap_or(0), Ordering::Relaxed);
}

/// Get configured maximum worker threads (None = auto).
pub fn get_max_workers() -> Option<usize> {
    match MAX_WORKERS.load(Ordering::Relaxed) {
        0 => None,
        n => Some(n),
    }
}

struct WorkerBudgetGuard {
    reserved_extra: usize,
}

impl WorkerBudgetGuard {
    /// Acquire up to `requested` total worker threads within the global CPU budget.
    /// Always guarantees at least 1 worker (the calling thread) so concurrent jobs
    /// can never deadlock, while preventing N_jobs * N_cpus thread oversubscription
    /// on resource-constrained devices (Raspberry Pi 4, iOS Network Extensions).
    fn acquire(requested: usize, global_cap: usize) -> (usize, Self) {
        if requested <= 1 || global_cap <= 1 {
            return (1, Self { reserved_extra: 0 });
        }
        let max_extra = requested - 1;
        let cap_extra = global_cap.saturating_sub(1);
        let mut acquired_extra = 0usize;
        while acquired_extra < max_extra {
            let cur = ACTIVE_STAMP_WORKERS.load(Ordering::Relaxed);
            if cur >= cap_extra {
                break;
            }
            let want = (max_extra - acquired_extra).min(cap_extra - cur);
            if ACTIVE_STAMP_WORKERS
                .compare_exchange_weak(
                    cur,
                    cur + want,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                acquired_extra += want;
                break;
            }
        }
        (
            1 + acquired_extra,
            Self {
                reserved_extra: acquired_extra,
            },
        )
    }
}

impl Drop for WorkerBudgetGuard {
    fn drop(&mut self) {
        if self.reserved_extra > 0 {
            ACTIVE_STAMP_WORKERS.fetch_sub(self.reserved_extra, Ordering::Release);
        }
    }
}

fn global_worker_cap() -> usize {
    let cpus = thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let configured = MAX_WORKERS.load(Ordering::Relaxed);
    if configured > 0 {
        configured.min(cpus).max(1)
    } else {
        cpus.max(1)
    }
}

fn effective_workers(cost: f64, pooling_threshold: f64) -> (usize, WorkerBudgetGuard) {
    if cost < pooling_threshold {
        return (1, WorkerBudgetGuard { reserved_extra: 0 });
    }
    let cap = global_worker_cap();
    WorkerBudgetGuard::acquire(cap, cap)
}

/// Cancel an in-progress stamp job registered under `job_id`.
pub fn cancel_work(job_id: &[u8]) {
    if let Ok(jobs) = ACTIVE_JOBS.lock() {
        if let Some(flag) = jobs.get(job_id) {
            flag.store(true, Ordering::Relaxed);
        }
    }
}

/// Convert floating-point cost to 8-bit fixed-point (`0..=25600`).
#[inline]
pub fn cost_to_fp(cost: f64) -> u32 {
    if !cost.is_finite() || cost <= 0.0 {
        return 0;
    }
    let v = (cost * (COST_FP as f64) + 0.5).floor();
    let cap = (STAMP_COST_CAP * COST_FP) as f64;
    if v >= cap {
        STAMP_COST_CAP * COST_FP
    } else if v <= 0.0 {
        0
    } else {
        v as u32
    }
}

/// Convert 8-bit fixed-point cost to big-endian 2-byte representation `[int, frac]`.
#[inline]
pub fn fp_to_bytes(fp: u32) -> [u8; 2] {
    [((fp >> COST_FP_BITS) & 0xFF) as u8, (fp & 0xFF) as u8]
}

/// Convert floating-point cost to 2-byte fixed-point representation `[int, frac]`.
#[inline]
pub fn cost_to_bytes(cost: f64) -> [u8; 2] {
    fp_to_bytes(cost_to_fp(cost))
}

/// Decode 2-byte big-endian fixed-point cost into fixed-point integer.
#[inline]
pub fn fp_from_bytes(b: [u8; 2]) -> u32 {
    ((b[0] as u32) << COST_FP_BITS) | (b[1] as u32)
}

/// Convert fixed-point cost to `f64`.
#[inline]
pub fn cost_from_fp(fp: u32) -> f64 {
    (fp as f64) / (COST_FP as f64)
}

/// Decode 2-byte big-endian fixed-point cost into `f64`.
#[inline]
pub fn cost_from_bytes(b: [u8; 2]) -> f64 {
    cost_from_fp(fp_from_bytes(b))
}

/// Quantize a floating-point cost onto the 1/256 fixed-point grid.
#[inline]
pub fn quantize_cost(cost: f64) -> f64 {
    cost_from_fp(cost_to_fp(cost))
}

/// Integer floor of a fixed-point cost (legacy display helper).
#[inline]
pub fn cost_int(fp: u32) -> u32 {
    fp >> COST_FP_BITS
}

/// Compute exact 256-bit target threshold for fixed-point cost `fp` (`0..=25600`).
/// Exact parity with Python `RNS.Stamps.target_from_fp(fp)`.
#[inline]
pub fn target_from_fp(fp: u32) -> Target256 {
    let clamped = fp.min(STAMP_COST_CAP * COST_FP);
    if clamped == 0 {
        return Target256 {
            bytes: [0xFF; 32],
            all_pass: true,
        };
    }

    let diff = 256 * COST_FP - clamped;
    let i = diff / COST_FP; // 156..=255
    let f = (diff % COST_FP) as usize; // 0..=255
    let val = TAB[f]; // 34-bit value (bit 33 is 1)

    // (TAB[f] << i) >> 33 == TAB[f] << (i - 33) since i >= 156 >= 33.
    let shift = i - MANTISSA_BITS; // 123..=222
    let limb_idx = (shift / 64) as usize; // 1..=3
    let bit_off = shift % 64;

    let mut le = [0u64; 4];
    le[limb_idx] |= val << bit_off;
    if bit_off > 0 && limb_idx + 1 < 4 {
        le[limb_idx + 1] |= val >> (64 - bit_off);
    }

    let mut bytes = [0u8; 32];
    bytes[0..8].copy_from_slice(&le[3].to_be_bytes());
    bytes[8..16].copy_from_slice(&le[2].to_be_bytes());
    bytes[16..24].copy_from_slice(&le[1].to_be_bytes());
    bytes[24..32].copy_from_slice(&le[0].to_be_bytes());

    Target256 {
        bytes,
        all_pass: false,
    }
}

/// Compute 256-bit target threshold for floating-point cost.
#[inline]
pub fn target_from_cost(cost: f64) -> Target256 {
    target_from_fp(cost_to_fp(cost))
}

/// Expand stamp workblock.
/// When `expand_rounds == 0` (the 1.6.2 universal default), returns `material` directly.
/// When `expand_rounds > 0`, runs legacy HKDF-SHA256 expansion matching `RNS/Stamps.py`.
pub fn stamp_workblock(material: &[u8], expand_rounds: usize) -> Vec<u8> {
    if expand_rounds == 0 {
        return material.to_vec();
    }
    let mut workblock = Vec::with_capacity(expand_rounds * WORKBLOCK_EXPAND_CHUNK);
    let mut chunk = [0u8; WORKBLOCK_EXPAND_CHUNK];
    let mut salt_buf = Vec::with_capacity(material.len() + 9);

    for n in 0..expand_rounds {
        salt_buf.clear();
        salt_buf.extend_from_slice(material);
        encode_msgpack_uint(&mut salt_buf, n as u64);

        let salt = Sha256::digest(&salt_buf);
        let hk = Hkdf::<Sha256>::new(Some(&salt), material);
        if hk.expand(&[], &mut chunk).is_ok() {
            workblock.extend_from_slice(&chunk);
        }
    }
    workblock
}

#[inline]
fn encode_msgpack_uint(out: &mut Vec<u8>, n: u64) {
    if n <= 0x7f {
        out.push(n as u8);
    } else if n <= 0xff {
        out.push(0xcc);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xcd);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xce);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

/// Compute exact fractional stamp value (`0.0..=256.0`) directly from a 32-byte SHA-256 digest.
/// Zero heap allocations. Exact parity with `RNS.Stamps.stamp_value`.
#[inline]
pub fn stamp_value_from_hash(hash: &[u8; 32]) -> f64 {
    let w0 = u64::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ]);
    let w1 = u64::from_be_bytes([
        hash[8], hash[9], hash[10], hash[11], hash[12], hash[13], hash[14], hash[15],
    ]);
    let w2 = u64::from_be_bytes([
        hash[16], hash[17], hash[18], hash[19], hash[20], hash[21], hash[22], hash[23],
    ]);
    let w3 = u64::from_be_bytes([
        hash[24], hash[25], hash[26], hash[27], hash[28], hash[29], hash[30], hash[31],
    ]);

    if (w0 | w1 | w2 | w3) == 0 {
        return 256.0;
    }

    let words = [w0, w1, w2, w3];
    let lz = if w0 != 0 {
        w0.leading_zeros()
    } else if w1 != 0 {
        64 + w1.leading_zeros()
    } else if w2 != 0 {
        128 + w2.leading_zeros()
    } else {
        192 + w3.leading_zeros()
    };

    let word_idx = (lz / 64) as usize;
    let bit_off = lz % 64;
    let top64 = if bit_off == 0 {
        words[word_idx]
    } else {
        let hi = words[word_idx] << bit_off;
        let lo = if word_idx + 1 < 4 {
            words[word_idx + 1] >> (64 - bit_off)
        } else {
            0
        };
        hi | lo
    };

    // Normalized 34-bit mantissa (leading 1 + 33 significand bits).
    let mn = top64 >> (64 - (MANTISSA_BITS + 1));

    // Exact equivalent of Python `bisect_right(TAB, mn)`
    let idx = TAB.partition_point(|&t| t <= mn) as u32;
    let value_fp = ((lz + 1) << COST_FP_BITS) - idx;
    cost_from_fp(value_fp)
}

/// Compute exact fractional stamp value (`0.0..=256.0`) for `(workblock, stamp)`.
/// Zero heap allocations.
#[inline]
pub fn stamp_value(workblock: &[u8], stamp: &[u8]) -> f64 {
    let mut hasher = Sha256::new();
    hasher.update(workblock);
    hasher.update(stamp);
    let digest: [u8; 32] = hasher.finalize().into();
    stamp_value_from_hash(&digest)
}

/// Legacy integer leading-zero-bit stamp value (`RNS.Stamps.stamp_value_legacy`).
#[inline]
pub fn stamp_value_legacy(workblock: &[u8], stamp: &[u8]) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(workblock);
    hasher.update(stamp);
    let digest: [u8; 32] = hasher.finalize().into();
    let mut lz = 0u32;
    for b in digest {
        if b == 0 {
            lz += 8;
        } else {
            lz += b.leading_zeros();
            break;
        }
    }
    lz
}

/// Check if `stamp` satisfies `target_cost` over `workblock`.
/// Zero heap allocations.
#[inline]
pub fn stamp_valid(stamp: &[u8], target_cost: f64, workblock: &[u8]) -> bool {
    let target = target_from_cost(target_cost);
    if target.all_pass {
        return true;
    }
    let mut hasher = Sha256::new();
    hasher.update(workblock);
    hasher.update(stamp);
    let digest: [u8; 32] = hasher.finalize().into();
    target.matches(&digest)
}

/// Generate a stamp of `stamp_size` bytes (default 32, or 14 for destinations/PRs)
/// satisfying `stamp_cost` over `material` with `expand_rounds` (0 = universal default).
///
/// Uses `Sha256` prefix-state cloning, stack-only candidate buffers, cooperative
/// cancellation, optional timeout, and `thread::scope` so zero worker threads can leak.
/// Returns `Some((stamp_bytes, value, rounds))` or `None` on timeout/cancellation.
pub fn generate_stamp_with_options(
    material: &[u8],
    stamp_cost: f64,
    expand_rounds: usize,
    stamp_size: usize,
    timeout: Option<f64>,
    cancel: Option<Arc<AtomicBool>>,
    job_id: Option<&[u8]>,
) -> Option<(Vec<u8>, f64, u64)> {
    let stamp_len = stamp_size.clamp(1, 64);
    let target = target_from_cost(stamp_cost);

    let workblock_owned: Vec<u8>;
    let workblock: &[u8] = if expand_rounds == 0 {
        material
    } else {
        workblock_owned = stamp_workblock(material, expand_rounds);
        &workblock_owned
    };

    if target.all_pass {
        let mut s = vec![0u8; stamp_len];
        OsRng.fill_bytes(&mut s);
        let val = stamp_value(workblock, &s);
        return Some((s, val, 1));
    }

    let stop = cancel.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    if let Some(id) = job_id {
        if let Ok(mut jobs) = ACTIVE_JOBS.lock() {
            jobs.insert(id.to_vec(), Arc::clone(&stop));
        }
    }

    let deadline = timeout.map(|t| Instant::now() + Duration::from_secs_f64(t.max(0.0)));
    let (workers, _worker_guard) = effective_workers(stamp_cost, POOLING_THRESHOLD_COST);
    let base_hasher = Sha256::new_with_prefix(workblock);
    let total_rounds = AtomicU64::new(0);
    let result: Mutex<Option<([u8; 64], f64)>> = Mutex::new(None);

    let result_ref = &result;
    let total_rounds_ref = &total_rounds;
    let stop_ref = &stop;
    let base_hasher_ref = &base_hasher;

    let run_worker = || {
        let mut candidate = [0u8; 64];
        OsRng.fill_bytes(&mut candidate[..stamp_len]);
        let mut counter = u64::from_le_bytes([
            candidate[0],
            candidate[1],
            candidate[2],
            candidate[3],
            candidate[4],
            candidate[5],
            candidate[6],
            candidate[7],
        ]);
        let mut local_rounds: u64 = 0;

        loop {
            if (local_rounds & (STOP_CHECK_INTERVAL - 1)) == 0 {
                if stop_ref.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        stop_ref.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }

            counter = counter.wrapping_add(1);
            let cbytes = counter.to_le_bytes();
            let copy_n = stamp_len.min(8);
            candidate[..copy_n].copy_from_slice(&cbytes[..copy_n]);

            let mut hasher = base_hasher_ref.clone();
            hasher.update(&candidate[..stamp_len]);
            let digest: [u8; 32] = hasher.finalize().into();
            local_rounds += 1;

            if target.matches(&digest) {
                if !stop_ref.swap(true, Ordering::AcqRel) {
                    let val = stamp_value_from_hash(&digest);
                    if let Ok(mut guard) = result_ref.lock() {
                        *guard = Some((candidate, val));
                    }
                }
                break;
            }
        }
        total_rounds_ref.fetch_add(local_rounds, Ordering::Relaxed);
    };

    if workers <= 1 {
        run_worker();
    } else {
        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(run_worker);
            }
        });
    }

    if let Some(id) = job_id {
        if let Ok(mut jobs) = ACTIVE_JOBS.lock() {
            jobs.remove(id);
        }
    }

    let rounds = total_rounds.load(Ordering::Relaxed);
    result
        .into_inner()
        .ok()
        .flatten()
        .map(|(buf, val)| (buf[..stamp_len].to_vec(), val, rounds))
}

/// Convenience wrapper matching `RNS.Stamps.generate_stamp(material, stamp_cost, expand_rounds=0)`.
pub fn generate_stamp(
    material: &[u8],
    stamp_cost: f64,
    expand_rounds: usize,
) -> Option<(Vec<u8>, f64)> {
    generate_stamp_with_options(
        material,
        stamp_cost,
        expand_rounds,
        STAMP_SIZE,
        None,
        None,
        None,
    )
    .map(|(s, v, _)| (s, v))
}

/// Generate a 14-byte destination or path-request stamp (`STAMPLENGTH = 14`).
pub fn generate_short_stamp(
    material: &[u8],
    stamp_cost: f64,
    timeout: Option<f64>,
    cancel: Option<Arc<AtomicBool>>,
) -> Option<(Vec<u8>, f64)> {
    generate_stamp_with_options(
        material,
        stamp_cost,
        WORKBLOCK_EXPAND_ROUNDS,
        DESTINATION_STAMP_SIZE,
        timeout,
        cancel,
        None,
    )
    .map(|(s, v, _)| (s, v))
}

/// Generate an X25519 keypair whose 32-byte public key satisfies `stamp_cost`
/// over `material` (`SHA256(material || x25519_pub) <= target`).
///
/// Batches `OsRng` reads into a 2 KiB stack buffer (64 keys/syscall) so every
/// private key is 100% OS-CSPRNG derived with zero heap allocations per attempt.
/// Returns `Some(([prv; 32], [pub; 32], value, rounds))` or `None` on timeout/cancel.
pub fn generate_stamped_key_with_options(
    material: &[u8],
    stamp_cost: f64,
    timeout: Option<f64>,
    cancel: Option<Arc<AtomicBool>>,
) -> Option<([u8; 32], [u8; 32], f64, u64)> {
    let target = target_from_cost(stamp_cost);

    if target.all_pass {
        let mut prv = [0u8; 32];
        OsRng.fill_bytes(&mut prv);
        let pub_k = *X25519PublicKey::from(&X25519PrivateKey::from(prv)).as_bytes();
        let val = stamp_value(material, &pub_k);
        return Some((prv, pub_k, val, 1));
    }

    let stop = cancel.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let deadline = timeout.map(|t| Instant::now() + Duration::from_secs_f64(t.max(0.0)));
    let (workers, _worker_guard) = effective_workers(stamp_cost, KEYSTAMP_POOLING_THRESHOLD);
    let base_hasher = Sha256::new_with_prefix(material);
    let total_rounds = AtomicU64::new(0);
    let result: Mutex<Option<KeyStampResult>> = Mutex::new(None);

    let result_ref = &result;
    let total_rounds_ref = &total_rounds;
    let stop_ref = &stop;
    let base_hasher_ref = &base_hasher;

    let run_worker = || {
        const BATCH_KEYS: usize = 64;
        let mut rng_batch = [0u8; 32 * BATCH_KEYS];
        let mut batch_idx = BATCH_KEYS;
        let mut local_rounds: u64 = 0;

        loop {
            if (local_rounds & 15) == 0 {
                if stop_ref.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        stop_ref.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }

            if batch_idx >= BATCH_KEYS {
                OsRng.fill_bytes(&mut rng_batch);
                batch_idx = 0;
            }
            let offset = batch_idx * 32;
            batch_idx += 1;

            let mut prv = [0u8; 32];
            prv.copy_from_slice(&rng_batch[offset..offset + 32]);
            let pub_k = *X25519PublicKey::from(&X25519PrivateKey::from(prv)).as_bytes();

            let mut hasher = base_hasher_ref.clone();
            hasher.update(pub_k);
            let digest: [u8; 32] = hasher.finalize().into();
            local_rounds += 1;

            if target.matches(&digest) {
                if !stop_ref.swap(true, Ordering::AcqRel) {
                    let val = stamp_value_from_hash(&digest);
                    if let Ok(mut guard) = result_ref.lock() {
                        *guard = Some((prv, pub_k, val));
                    }
                }
                break;
            }
        }
        total_rounds_ref.fetch_add(local_rounds, Ordering::Relaxed);
    };

    if workers <= 1 {
        run_worker();
    } else {
        thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(run_worker);
            }
        });
    }

    let rounds = total_rounds.load(Ordering::Relaxed);
    result
        .into_inner()
        .ok()
        .flatten()
        .map(|(prv, pub_k, val)| (prv, pub_k, val, rounds))
}

/// Convenience wrapper matching `RNS.Stamps.generate_stamped_key(material, stamp_cost)`.
pub fn generate_stamped_key(material: &[u8], stamp_cost: f64) -> Option<([u8; 32], [u8; 32], f64)> {
    generate_stamped_key_with_options(material, stamp_cost, None, None)
        .map(|(prv, pub_k, val, _)| (prv, pub_k, val))
}

// ---------------------------------------------------------------------------
// Atomic Destination Stamp Persistence (`.dstamp`)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct DestinationStampFile {
    v: u8,
    #[serde(with = "serde_bytes")]
    stamp: Vec<u8>,
    value: f64,
    generated: f64,
}

/// Return `<storage_path>/stamps`, optionally creating it.
pub fn stamps_dir(create: bool) -> Option<PathBuf> {
    let storage = crate::reticulum::storage_path();
    let dir = storage.join("stamps");
    if create && !dir.is_dir() {
        if let Err(e) = fs::create_dir_all(&dir) {
            crate::log(
                format!("An error occurred while creating destination stamp storage path: {e}"),
                crate::LOG_WARNING,
                false,
                false,
            );
            return None;
        }
    }
    Some(dir)
}

/// Return `<storage_path>/stamps/<dest_hash_hex>.dstamp`.
pub fn destination_stamp_file(destination_hash: &[u8], create: bool) -> Option<PathBuf> {
    let dir = stamps_dir(create)?;
    let filename = format!(
        "{}{}",
        crate::hexrep(destination_hash, false),
        DESTINATION_STAMP_EXTENSION
    );
    Some(dir.join(filename))
}

/// Atomically persist a destination stamp to `<storage_path>/stamps/<hash>.dstamp`.
pub fn store_destination_stamp(destination_hash: &[u8], stamp: &[u8], value: f64) -> bool {
    let Some(file_path) = destination_stamp_file(destination_hash, true) else {
        return false;
    };
    let generated = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);

    let entry = DestinationStampFile {
        v: STAMP_FILE_VERSION,
        stamp: stamp.to_vec(),
        value,
        generated,
    };

    let data = match rmp_serde::encode::to_vec_named(&entry) {
        Ok(d) => d,
        Err(e) => {
            crate::log(
                format!("Could not encode destination stamp: {e}"),
                crate::LOG_WARNING,
                false,
                false,
            );
            return false;
        }
    };

    let temp_path = PathBuf::from(format!(
        "{}.{}.tmp",
        file_path.display(),
        std::process::id()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&temp_path)?;
        f.write_all(&data)?;
        f.sync_all()?;
        fs::rename(&temp_path, &file_path)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&temp_path);
        crate::log(
            format!("An error occurred while persisting destination stamp: {e}"),
            crate::LOG_WARNING,
            false,
            false,
        );
        return false;
    }

    true
}

/// Load and validate a persisted destination stamp against `(material, required_value)`.
/// Never panics on missing, truncated, or corrupted files.
pub fn load_destination_stamp(
    destination_hash: &[u8],
    material: &[u8],
    required_value: f64,
) -> Option<(Vec<u8>, f64)> {
    let file_path = destination_stamp_file(destination_hash, false)?;
    if !file_path.is_file() {
        return None;
    }
    let bytes = match fs::read(&file_path) {
        Ok(b) => b,
        Err(e) => {
            crate::log(
                format!(
                    "Ignoring unreadable destination stamp file for {}: {e}",
                    crate::prettyhexrep(destination_hash)
                ),
                crate::LOG_WARNING,
                false,
                false,
            );
            return None;
        }
    };
    let entry: DestinationStampFile = match rmp_serde::decode::from_slice(&bytes) {
        Ok(e) => e,
        Err(e) => {
            crate::log(
                format!(
                    "Ignoring corrupt destination stamp file for {}: {e}",
                    crate::prettyhexrep(destination_hash)
                ),
                crate::LOG_WARNING,
                false,
                false,
            );
            return None;
        }
    };
    if entry.v != STAMP_FILE_VERSION || entry.stamp.len() != DESTINATION_STAMP_SIZE {
        return None;
    }
    let val = stamp_value(material, &entry.stamp);
    if !stamp_valid(&entry.stamp, required_value, material) {
        return None;
    }
    Some((entry.stamp, val))
}

// Process-global destination stamp cache and background job deduplication table,
// keyed by destination_hash (adapted from @redmanu/Reticulum-rust).
static DESTINATION_STAMPS: Lazy<Mutex<HashMap<Vec<u8>, (Vec<u8>, f64)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static DESTINATION_STAMP_JOBS: Lazy<Mutex<HashSet<Vec<u8>>>> =
    Lazy::new(|| Mutex::new(HashSet::new()));

pub fn cache_destination_stamp(destination_hash: &[u8], stamp: &[u8], value: f64) {
    let mut cache = DESTINATION_STAMPS.lock().unwrap_or_else(|e| e.into_inner());
    cache.insert(destination_hash.to_vec(), (stamp.to_vec(), value));
}

pub fn cached_destination_stamp(
    destination_hash: &[u8],
    material: &[u8],
    required_value: f64,
) -> Option<(Vec<u8>, f64)> {
    let min_val = quantize_cost(required_value);
    {
        let cache = DESTINATION_STAMPS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((stamp, value)) = cache.get(destination_hash) {
            if stamp.len() == DESTINATION_STAMP_SIZE
                && *value >= min_val
                && stamp_valid(stamp, required_value, material)
            {
                return Some((stamp.clone(), *value));
            }
        }
    }
    let loaded = load_destination_stamp(destination_hash, material, required_value)?;
    cache_destination_stamp(destination_hash, &loaded.0, loaded.1);
    Some(loaded)
}

pub fn claim_destination_stamp_job(destination_hash: &[u8]) -> bool {
    DESTINATION_STAMP_JOBS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(destination_hash.to_vec())
}

pub fn release_destination_stamp_job(destination_hash: &[u8]) {
    DESTINATION_STAMP_JOBS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(destination_hash);
}

pub fn is_destination_stamp_job_running(destination_hash: &[u8]) -> bool {
    DESTINATION_STAMP_JOBS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(destination_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_and_param_digests_match_upstream_162() {
        assert_eq!(TAB.len(), COST_FP as usize);
        assert_eq!(TAB[0], 1u64 << MANTISSA_BITS);
        for w in TAB.windows(2) {
            assert!(w[1] > w[0], "TAB must be strictly increasing");
        }

        let joined: String = TAB
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let tab_hash = crate::hexrep(&Sha256::digest(joined.as_bytes()), false);
        assert_eq!(tab_hash, TAB_DIGEST, "TAB_DIGEST mismatch against RNS 1.6.2");

        let prm = format!(
            "master|{}|{}|{}|{}|{}|",
            TAB_DIGEST,
            MANTISSA_BITS,
            TAB.len(),
            COST_FP_BITS,
            COST_FP
        );
        let prm_hash = crate::hexrep(&Sha256::digest(prm.as_bytes()), false);
        assert_eq!(prm_hash, PRM_DIGEST, "PRM_DIGEST mismatch against RNS 1.6.2");
    }

    #[test]
    fn cost_fixed_point_roundtrip_and_clamping() {
        assert_eq!(cost_to_fp(-5.0), 0);
        assert_eq!(cost_to_fp(0.0), 0);
        assert_eq!(cost_to_fp(12.5), 12 * 256 + 128);
        assert_eq!(cost_to_fp(15.8), 4045);
        assert_eq!(cost_to_fp(23.5), 23 * 256 + 128);
        assert_eq!(cost_to_fp(25.0), 25 * 256);
        assert_eq!(cost_to_fp(150.0), 100 * 256);
        assert_eq!(cost_to_bytes(12.5), [12, 128]);
        assert!((cost_from_bytes([12, 128]) - 12.5).abs() < 1e-12);
        assert_eq!(quantize_cost(15.8), 4045.0 / 256.0);
    }

    #[test]
    fn stamp_generation_and_validation_universal_and_legacy() {
        let material = b"reticulum-1.6.2-stamp-test-material";
        let (stamp, val, rounds) = generate_stamp_with_options(
            material,
            10.5,
            0,
            DESTINATION_STAMP_SIZE,
            Some(5.0),
            None,
            None,
        )
        .expect("stamp generation should succeed");
        assert_eq!(stamp.len(), DESTINATION_STAMP_SIZE);
        assert!(rounds >= 1);
        assert!(val >= quantize_cost(10.5));
        assert!(stamp_valid(&stamp, 10.5, material));
        assert!(!stamp_valid(&stamp, 60.0, material));

        // Legacy expand_rounds = 20 workblock
        let wb = stamp_workblock(material, 20);
        assert_eq!(wb.len(), 20 * WORKBLOCK_EXPAND_CHUNK);
        let (lstamp, lval) = generate_stamp(material, 8.25, 20).expect("legacy stamp");
        assert!(lval >= quantize_cost(8.25));
        assert!(stamp_valid(&lstamp, 8.25, &wb));
    }

    #[test]
    fn stamped_key_generation_and_cancellation() {
        let material = b"reticulum-1.6.2-lr-material-48-bytes-padded-here";
        let (prv, pub_k, val, rounds) =
            generate_stamped_key_with_options(material, 8.5, Some(5.0), None)
                .expect("stamped key should succeed");
        assert!(rounds >= 1);
        assert_eq!(
            *X25519PublicKey::from(&X25519PrivateKey::from(prv)).as_bytes(),
            pub_k
        );
        assert!(val >= quantize_cost(8.5));
        assert!(stamp_valid(&pub_k, 8.5, material));

        // Pre-cancelled job exits immediately with None and zero leaked threads
        let cancel = Arc::new(AtomicBool::new(true));
        let res = generate_stamped_key_with_options(material, 40.0, Some(5.0), Some(cancel));
        assert!(res.is_none());
    }

    #[test]
    fn extreme_low_hash_stamp_value_no_overflow() {
        assert_eq!(stamp_value_from_hash(&[0u8; 32]), 256.0);
        let mut tiny = [0u8; 32];
        tiny[31] = 1;
        let v = stamp_value_from_hash(&tiny);
        assert!((255.0..=256.0).contains(&v), "unexpected value {v}");
    }
}
