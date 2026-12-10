//! Comprehensive RNS 1.6.2 parity, Python oracle, negative enforcement,
//! filtering, culling, concurrency, and 10,000+ packet fuzz test suite.

use reticulum_rust::destination::{Destination, DestinationType};
use reticulum_rust::discovery::{self, InterfaceAnnouncer};
use reticulum_rust::identity::{
    AnnounceValidationResult, Identity, EXTPAYLOADMARKER, KEYSIZE, NAME_HASH_LENGTH, STAMPLENGTH,
};
use reticulum_rust::interfaces::interface::Interface;
use reticulum_rust::link::{self, REASON_STAMP_FAILURE};
use reticulum_rust::packet::{
    Packet, ANNOUNCE, DATA, FLAG_UNSET, HEADER_1, HEADER_2, LINKREQUEST, NONE,
};
use reticulum_rust::reticulum::TRUNCATED_HASHLENGTH;
use reticulum_rust::stamps;
use reticulum_rust::transport::{
    InterfaceStubConfig, Transport, BROADCAST, MODE_TRANSPORT, PR_EXT_HEADERLENGTH,
    PR_EXT_PAYLOADLENGTH, PR_STAMPED_LENGTH, REVERSE_TIMEOUT,
};
use reticulum_rust::version::VERSION;
use std::collections::HashSet;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

static SUITE_LOCK: once_cell::sync::Lazy<Mutex<()>> =
    once_cell::sync::Lazy::new(|| Mutex::new(()));

struct DefaultConfigGuard;
impl DefaultConfigGuard {
    fn new() -> Self {
        Transport::reset_stamp_config_to_defaults();
        Identity::reset_validation_caches();
        Self
    }
}
impl Drop for DefaultConfigGuard {
    fn drop(&mut self) {
        Transport::reset_stamp_config_to_defaults();
        Identity::reset_validation_caches();
        stamps::set_max_workers(None);
    }
}

fn find_python_162() -> String {
    for candidate in [
        "/tmp/work-162/venv/bin/python3",
        ".virtualization/reticulum-rust-162/venv/bin/python3",
        ".virtualization/reticulum-rust-162/.venv/bin/python3",
    ] {
        if std::path::Path::new(candidate).exists() {
            return candidate.to_string();
        }
    }
    let rel = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.venv/bin/python3");
    if rel.exists() {
        return rel.to_string_lossy().to_string();
    }
    panic!("Python RNS 1.6.2 venv not found");
}

fn run_py(script: &str, args: &[&str]) -> String {
    let py = find_python_162();
    let out = Command::new(&py)
        .arg("-c")
        .arg(script)
        .args(args)
        .output()
        .expect("failed to execute python 1.6.2 oracle");
    assert!(
        out.status.success(),
        "Python oracle failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    reticulum_rust::hexrep(bytes, false)
}

#[test]
fn t01_default_162_constants_and_enforcement_flags() {
    let _lock = SUITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = DefaultConfigGuard::new();

    assert_eq!(VERSION, "1.6.2");
    assert!(Transport::stamps_enabled());
    assert!(Transport::stamps_enforced());
    assert!(Transport::lr_stamps_enforced());
    assert!(Transport::stamp_destinations());
    assert!(Transport::stamp_prs());
    assert!(Transport::stamp_lrs());
    assert!(Transport::always_stamp_lrs());

    assert!((Transport::destination_cost() - 23.5).abs() < 1e-9);
    assert!((Transport::destination_value() - 25.0).abs() < 1e-9);
    assert!((Transport::pr_cost() - 15.8).abs() < 1e-9);
    assert!((Transport::pr_value() - 15.8).abs() < 1e-9);
    assert!((Transport::lr_cost() - 12.5).abs() < 1e-9);
    assert!((Transport::pr_stamp_timeout() - 15.0).abs() < 1e-9);
    assert!((Transport::link_stamp_timeout() - 15.0).abs() < 1e-9);

    assert!((REVERSE_TIMEOUT - 180.0).abs() < 1e-9);
    assert_eq!(Interface::MAX_HELD_ANNOUNCES, 64);
    assert_eq!(EXTPAYLOADMARKER, 0xC1);
    assert_eq!(STAMPLENGTH, 14);
    assert_eq!(REASON_STAMP_FAILURE, 0x04);
    assert_eq!(InterfaceAnnouncer::WORKBLOCK_EXPAND_ROUNDS, 0);
    assert_eq!(discovery::IMPLEMENTATION_NAME, "RNS");
}

#[test]
fn t02_python_oracle_stamp_math_workblocks_and_scoring() {
    let _lock = SUITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = DefaultConfigGuard::new();

    let costs = [
        0.0_f64, 0.5, 1.0, 8.0, 8.25, 10.5, 12.5, 15.8, 18.3, 23.5, 25.0, 32.75, 64.0, 100.0,
    ];
    let costs_csv = costs
        .iter()
        .map(|c| format!("{c}"))
        .collect::<Vec<_>>()
        .join(",");

    let py_out = run_py(
        r#"
import sys, hashlib, RNS
from RNS.Stamps import (
    cost_to_fp, cost_from_fp, cost_to_bytes, cost_from_bytes,
    target_from_fp, stamp_workblock, stamp_value, stamp_valid,
    generate_stamp, TAB_DIGEST, PRM_DIGEST
)
assert RNS.__version__ == "1.6.2", f"expected 1.6.2 got {RNS.__version__}"
costs = [float(x) for x in sys.argv[1].split(",")]
lines = [f"DIGESTS:{TAB_DIGEST}:{PRM_DIGEST}"]
for c in costs:
    fp = cost_to_fp(c)
    cf = cost_from_fp(fp)
    cb = cost_to_bytes(c)
    cfb = cost_from_bytes(cb)
    t = target_from_fp(fp)
    t_hex = "ALL" if t >= (1 << 256) else t.to_bytes(32, "big").hex()
    lines.append(f"COST:{c}:{fp}:{cf:.12f}:{cb.hex()}:{cfb:.12f}:{t_hex}")

mat = b"reticulum-1.6.2-oracle-material-vector"
wb0 = stamp_workblock(mat, expand_rounds=0)
wb20 = stamp_workblock(mat, expand_rounds=20)
lines.append("WB0:" + hashlib.sha256(wb0).hexdigest())
lines.append("WB20:" + hashlib.sha256(wb20).hexdigest())

ps0, pv0 = generate_stamp(mat, stamp_cost=10.5, expand_rounds=0)
lines.append(f"PYSTAMP0:{ps0.hex()}:{pv0:.12f}")
ps20, pv20 = generate_stamp(mat, stamp_cost=8.25, expand_rounds=20)
lines.append(f"PYSTAMP20:{ps20.hex()}:{pv20:.12f}")
print("\n".join(lines))
"#,
        &[&costs_csv],
    );

    let material = b"reticulum-1.6.2-oracle-material-vector";
    for line in py_out.lines() {
        if let Some(rest) = line.strip_prefix("DIGESTS:") {
            let parts: Vec<&str> = rest.split(':').collect();
            assert_eq!(parts[0], stamps::TAB_DIGEST);
            assert_eq!(parts[1], stamps::PRM_DIGEST);
        } else if let Some(rest) = line.strip_prefix("COST:") {
            let parts: Vec<&str> = rest.split(':').collect();
            let c: f64 = parts[0].parse().unwrap();
            let py_fp: u32 = parts[1].parse().unwrap();
            let py_cf: f64 = parts[2].parse().unwrap();
            let py_cb = hex_decode(parts[3]);
            let py_cfb: f64 = parts[4].parse().unwrap();
            let py_t = parts[5];

            let rs_fp = stamps::cost_to_fp(c);
            assert_eq!(rs_fp, py_fp, "cost_to_fp mismatch for {c}");
            assert!((stamps::cost_from_fp(rs_fp) - py_cf).abs() < 1e-12);
            let rs_cb = stamps::cost_to_bytes(c);
            assert_eq!(rs_cb.as_slice(), py_cb.as_slice(), "cost_to_bytes mismatch for {c}");
            assert!((stamps::cost_from_bytes(rs_cb) - py_cfb).abs() < 1e-12);

            let rs_t = stamps::target_from_fp(rs_fp);
            if py_t == "ALL" {
                assert!(rs_t.all_pass, "expected all_pass for {c}");
            } else {
                assert!(!rs_t.all_pass);
                assert_eq!(hex_encode(&rs_t.bytes), py_t, "target_from_fp mismatch for {c}");
            }
        } else if let Some(h) = line.strip_prefix("WB0:") {
            let wb0 = stamps::stamp_workblock(material, 0);
            let rs_h = hex_encode(&reticulum_rust::identity::full_hash(&wb0));
            assert_eq!(rs_h, h, "universal workblock mismatch");
        } else if let Some(h) = line.strip_prefix("WB20:") {
            let wb20 = stamps::stamp_workblock(material, 20);
            let rs_h = hex_encode(&reticulum_rust::identity::full_hash(&wb20));
            assert_eq!(rs_h, h, "legacy expand_rounds=20 workblock mismatch");
        } else if let Some(rest) = line.strip_prefix("PYSTAMP0:") {
            let parts: Vec<&str> = rest.split(':').collect();
            let s = hex_decode(parts[0]);
            let py_val: f64 = parts[1].parse().unwrap();
            let rs_val = stamps::stamp_value(material, &s);
            assert!((rs_val - py_val).abs() < 1e-12);
            assert!(stamps::stamp_valid(&s, 10.5, material));
        } else if let Some(rest) = line.strip_prefix("PYSTAMP20:") {
            let parts: Vec<&str> = rest.split(':').collect();
            let s = hex_decode(parts[0]);
            let py_val: f64 = parts[1].parse().unwrap();
            let wb20 = stamps::stamp_workblock(material, 20);
            let rs_val = stamps::stamp_value(&wb20, &s);
            assert!((rs_val - py_val).abs() < 1e-12);
            assert!(stamps::stamp_valid(&s, 8.25, &wb20));
        }
    }

    let (rs_s32, rs_v32) = stamps::generate_stamp(material, 10.5, 0).expect("rust 32B stamp");
    let (rs_s14, rs_v14) =
        stamps::generate_short_stamp(material, 10.5, Some(5.0), None).expect("rust 14B stamp");
    let (rs_leg, rs_vleg) = stamps::generate_stamp(material, 8.25, 20).expect("rust legacy stamp");

    let verify_out = run_py(
        r#"
import sys
from RNS.Stamps import stamp_workblock, stamp_value, stamp_valid
mat = b"reticulum-1.6.2-oracle-material-vector"
s32 = bytes.fromhex(sys.argv[1])
s14 = bytes.fromhex(sys.argv[2])
sleg = bytes.fromhex(sys.argv[3])
assert stamp_valid(s32, 10.5, mat)
assert stamp_valid(s14, 10.5, mat)
wb20 = stamp_workblock(mat, expand_rounds=20)
assert stamp_valid(sleg, 8.25, wb20)
print(f"{stamp_value(mat, s32):.12f}:{stamp_value(mat, s14):.12f}:{stamp_value(wb20, sleg):.12f}")
"#,
        &[&hex_encode(&rs_s32), &hex_encode(&rs_s14), &hex_encode(&rs_leg)],
    );
    let vals: Vec<f64> = verify_out.split(':').map(|x| x.parse().unwrap()).collect();
    assert!((vals[0] - rs_v32).abs() < 1e-12);
    assert!((vals[1] - rs_v14).abs() < 1e-12);
    assert!((vals[2] - rs_vleg).abs() < 1e-12);
}

#[test]
fn t03_python_oracle_all_four_network_stamp_primitives() {
    let _lock = SUITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = DefaultConfigGuard::new();

    Transport::set_destination_cost(10.0);
    Transport::set_destination_value(10.5);
    Transport::set_pr_cost(10.0);
    Transport::set_pr_value(10.5);
    Transport::set_lr_cost(9.5);

    // 1. Identity-embedded stamp
    let stamped_id = Identity::new_stamped(9.5).expect("stamped identity");
    let pub_bytes = stamped_id.get_public_key().unwrap();
    let rs_id_val = stamped_id.get_value().unwrap();
    assert!(rs_id_val >= stamps::quantize_cost(9.5));
    let py_id_val: f64 = run_py(
        r#"
import sys, RNS
pub = bytes.fromhex(sys.argv[1])
ident = RNS.Identity(create_keys=False)
ident.load_public_key(pub)
v = ident.get_value()
assert v >= RNS.Stamps.quantize_cost(9.5)
print(f"{v:.12f}")
"#,
        &[&hex_encode(&pub_bytes)],
    )
    .parse()
    .unwrap();
    assert!((py_id_val - rs_id_val).abs() < 1e-12);

    // 2. Destination 0xC1 stamped announce (Rust <-> Python)
    let mut dest = Destination::new_inbound(
        Some(stamped_id.clone()),
        DestinationType::Single,
        "oracle162".to_string(),
        vec!["dest".to_string()],
    )
    .expect("dest");
    dest.set_link_cost(11.25);
    let app_payload = b"rust-162-app-data";
    let mut ann_pkt = dest
        .announce(Some(app_payload), false, None, None, false)
        .expect("announce")
        .expect("packet");
    ann_pkt.pack();
    assert!(!ann_pkt.raw.is_empty());

    let py_ann_out = run_py(
        r#"
import sys, os, tempfile, RNS
raw = bytes.fromhex(sys.argv[1])
with tempfile.TemporaryDirectory() as td:
    with open(os.path.join(td, "config"), "w") as f:
        f.write("[reticulum]\nshare_instance = No\nenable_transport = No\n[logging]\nloglevel = 0\n[stamps]\ndestination_cost = 10.0\ndestination_value = 10.5\n[interfaces]\n")
    ret = RNS.Reticulum(configdir=td)
    pkt = RNS.Packet(None, b"")
    pkt.raw = raw
    assert pkt.unpack(), "python unpack failed"
    ok = RNS.Identity.validate_announce(pkt)
    assert ok, "python validate_announce rejected Rust 1.6.2 stamped announce"
    app_data = RNS.Identity.recall_app_data(pkt.destination_hash)
    sv = RNS.Identity.recall_stamp_value(pkt.destination_hash)
    lrc = RNS.Identity.recall_link_cost(pkt.destination_hash)
    assert app_data == b"rust-162-app-data", f"app_data mismatch: {app_data!r}"
    assert sv is not None and sv >= 10.0, f"stamp_value too low: {sv}"
    assert lrc is not None and abs(lrc - 11.25) < 1e-6, f"lr_cost mismatch: {lrc}"

    py_id = RNS.Identity()
    py_dest = RNS.Destination(py_id, RNS.Destination.IN, RNS.Destination.SINGLE, "oracle162", "pydest")
    py_dest.set_link_cost(12.5)
    py_pkt = py_dest.announce(app_data=b"python-162-app-data", send=False)
    py_pkt.pack()
    print(f"{sv:.12f}|{py_pkt.raw.hex()}|{py_dest.hash.hex()}|{py_dest.stamp_value:.12f}")
"#,
        &[&hex_encode(&ann_pkt.raw)],
    );
    let parts: Vec<&str> = py_ann_out.split('|').collect();
    let py_raw = hex_decode(parts[1]);
    let py_dest_hash = hex_decode(parts[2]);
    let py_dest_sv: f64 = parts[3].parse().unwrap();

    let mut rs_pkt = Packet::new(None, Vec::new(), ANNOUNCE, NONE, BROADCAST, HEADER_1, None, None, false, 0);
    rs_pkt.raw = py_raw;
    assert!(rs_pkt.unpack(), "Rust failed to unpack Python 1.6.2 announce");
    assert_eq!(rs_pkt.destination_hash.as_deref(), Some(py_dest_hash.as_slice()));
    let empty_bh = HashSet::new();
    let val_res = match Identity::validate_announce_162(
        &rs_pkt.data,
        rs_pkt.destination_hash.as_deref().unwrap(),
        rs_pkt.packet_hash.as_deref(),
        rs_pkt.context_flag,
        10.0,
        true,
        true,
        &empty_bh,
    ) {
        AnnounceValidationResult::Valid(info) => info,
        other => panic!("Rust validate_announce_162 rejected Python 1.6.2 stamped announce: {other:?}"),
    };
    assert_eq!(val_res.app_data.as_deref(), Some(&b"python-162-app-data"[..]));
    assert!((val_res.stamp_value.expect("stamp_value") - py_dest_sv).abs() < 1e-12);
    assert!((val_res.lr_cost.expect("lr_cost") - 12.5).abs() < 1e-6);

    // 3. Path Request 64-byte stamped wire layout (Rust <-> Python)
    let pr_dest = Identity::get_random_hash();
    let pr_tid = Identity::get_random_hash();
    let pr_tag = Identity::get_random_hash();
    let mut pr_mat = [0u8; 32];
    pr_mat[..16].copy_from_slice(&pr_dest);
    pr_mat[16..32].copy_from_slice(&pr_tag);
    let (pr_stamp, _) =
        stamps::generate_short_stamp(&pr_mat, 10.5, Some(5.0), None).expect("pr stamp");
    let mut rs_pr_payload = Vec::with_capacity(PR_STAMPED_LENGTH);
    rs_pr_payload.extend_from_slice(&pr_dest);
    rs_pr_payload.extend_from_slice(&pr_tid);
    rs_pr_payload.extend_from_slice(&pr_tag);
    rs_pr_payload.push(EXTPAYLOADMARKER);
    rs_pr_payload.push(0x00);
    rs_pr_payload.extend_from_slice(&pr_stamp);
    assert_eq!(rs_pr_payload.len(), PR_STAMPED_LENGTH);

    let py_pr_hex = run_py(
        r#"
import sys, os, RNS
from RNS.Stamps import generate_stamp
rs_pr = bytes.fromhex(sys.argv[1])
parsed = RNS.Transport.parse_path_request(rs_pr)
assert parsed is not None
dst, tid, tag, ext = parsed
assert ext is not None and len(ext) == 16 and ext[0] == 0xC1
assert RNS.Transport.validate_pr_stamp(ext[2:], dst, tag, required_value=10.0)

pdst = os.urandom(16)
ptid = os.urandom(16)
ptag = os.urandom(16)
pstamp, _ = generate_stamp(pdst + ptag, stamp_cost=10.5, expand_rounds=0, size=14)
py_pr = pdst + ptid + ptag + bytes([0xC1, 0x00]) + pstamp
assert len(py_pr) == 64
print(py_pr.hex())
"#,
        &[&hex_encode(&rs_pr_payload)],
    );
    let py_pr = hex_decode(&py_pr_hex);
    let (p_dst, p_tid, p_tag, p_stamp) =
        Transport::parse_path_request(&py_pr).expect("Rust failed to parse Python PR");
    assert!(p_tid.is_some());
    assert!(Transport::validate_pr_stamp(
        p_dst,
        p_tag,
        p_stamp.expect("stamp"),
        10.0
    ));

    // 4. Link Request stamped X25519 ephemeral keyset (Rust <-> Python)
    let lr_dest_hash = Identity::get_random_hash();
    let lr_sig_pub = [0x42u8; 32];
    let mut lr_mat = [0u8; 48];
    lr_mat[..16].copy_from_slice(&lr_dest_hash);
    lr_mat[16..48].copy_from_slice(&lr_sig_pub);
    let (_rs_prv, rs_pub, rs_lr_val, _) =
        stamps::generate_stamped_key_with_options(&lr_mat, 9.5, Some(5.0), None)
            .expect("rust stamped LR key");
    assert!(rs_lr_val >= stamps::quantize_cost(9.5));

    let py_lr_pub_hex = run_py(
        r#"
import sys
from RNS.Stamps import stamp_valid, generate_stamped_key
mat = bytes.fromhex(sys.argv[1])
rs_pub = bytes.fromhex(sys.argv[2])
assert stamp_valid(rs_pub, 9.5, mat)
(_, py_pub), py_val = generate_stamped_key(mat, stamp_cost=9.5)
assert py_val >= 9.5
print(py_pub.hex())
"#,
        &[&hex_encode(&lr_mat), &hex_encode(&rs_pub)],
    );
    let py_lr_pub = hex_decode(&py_lr_pub_hex);
    assert!(stamps::stamp_valid(&py_lr_pub, 9.5, &lr_mat));
}

#[test]
fn t04_negative_enforcement_violation_counters_and_legacy_discovery_compat() {
    let _lock = SUITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = DefaultConfigGuard::new();

    let iface_name = "test-162-neg-enforce";
    let mut cfg = InterfaceStubConfig::default();
    cfg.name = iface_name.to_string();
    cfg.online = Some(true);
    cfg.out = true;
    Transport::register_interface_stub_config(cfg);

    // 1. Unstamped announce rejected when enforcement ON
    Transport::set_stamps_enabled(false);
    Transport::set_stamp_destinations(false);
    let id = Identity::new(true);
    let mut dest = Destination::new_inbound(
        Some(id.clone()),
        DestinationType::Single,
        "neg162".to_string(),
        vec!["unstamped".to_string()],
    )
    .unwrap();
    let mut unstamped_ann = dest
        .announce(Some(b"plain"), false, None, None, false)
        .unwrap()
        .unwrap();
    unstamped_ann.pack();

    Transport::reset_stamp_config_to_defaults();
    Identity::reset_validation_caches();
    let empty_bh = HashSet::new();
    assert!(matches!(
        Identity::validate_announce_162(
            &unstamped_ann.data,
            unstamped_ann.destination_hash.as_deref().unwrap(),
            unstamped_ann.packet_hash.as_deref(),
            unstamped_ann.context_flag,
            23.5,
            true,
            true,
            &empty_bh,
        ),
        AnnounceValidationResult::NoStamp
    ));
    let _ = Transport::inbound(unstamped_ann.raw.clone(), Some(iface_name.to_string()));
    assert!(!Transport::has_path(
        unstamped_ann.destination_hash.as_deref().unwrap()
    ));
    let (v_after_ann, _, _, _, afrxc_after) = Transport::interface_violation_stats(iface_name);
    assert!(v_after_ann >= 1 && afrxc_after >= 1);

    // 2. Under-costed announce rejected
    Transport::set_destination_cost(8.0);
    Transport::set_destination_value(8.0);
    let id2 = Identity::new(true);
    let mut dest2 = Destination::new_inbound(
        Some(id2.clone()),
        DestinationType::Single,
        "neg162".to_string(),
        vec!["undercost".to_string()],
    )
    .unwrap();
    let mut weak_ann = dest2
        .announce(Some(b"weak"), false, None, None, false)
        .unwrap()
        .unwrap();
    weak_ann.pack();
    Transport::reset_stamp_config_to_defaults();
    Identity::reset_validation_caches();
    assert!(matches!(
        Identity::validate_announce_162(
            &weak_ann.data,
            weak_ann.destination_hash.as_deref().unwrap(),
            weak_ann.packet_hash.as_deref(),
            weak_ann.context_flag,
            23.5,
            true,
            true,
            &empty_bh,
        ),
        AnnounceValidationResult::InvalidStamp { .. }
    ));

    // 3. Unstamped & under-costed PRs rejected + increment protocol_violations
    let pr_dest = Identity::get_random_hash();
    let pr_tid = Identity::get_random_hash();
    let pr_tag = Identity::get_random_hash();
    let mut unstamped_pr = Vec::with_capacity(48);
    unstamped_pr.extend_from_slice(&pr_dest);
    unstamped_pr.extend_from_slice(&pr_tid);
    unstamped_pr.extend_from_slice(&pr_tag);
    let mut pr_pkt = Packet::new(
        None,
        unstamped_pr.clone(),
        DATA,
        NONE,
        BROADCAST,
        HEADER_1,
        None,
        None,
        false,
        0,
    );
    pr_pkt.receiving_interface = Some(iface_name.to_string());
    let before_pr = Transport::interface_violation_stats(iface_name).0;
    Transport::path_request_handler(&unstamped_pr, &pr_pkt);
    assert!(Transport::interface_violation_stats(iface_name).0 > before_pr);

    let mut bad_pr = unstamped_pr.clone();
    bad_pr.push(EXTPAYLOADMARKER);
    bad_pr.push(0x00);
    bad_pr.extend_from_slice(&[0u8; 14]);
    let mut bad_pr_pkt = Packet::new(
        None,
        bad_pr.clone(),
        DATA,
        NONE,
        BROADCAST,
        HEADER_1,
        None,
        None,
        false,
        0,
    );
    bad_pr_pkt.receiving_interface = Some(iface_name.to_string());
    let before_bad_pr = Transport::interface_violation_stats(iface_name).0;
    Transport::path_request_handler(&bad_pr, &bad_pr_pkt);
    assert!(Transport::interface_violation_stats(iface_name).0 > before_bad_pr);

    // 4. Under-costed LR rejected + increments protocol_violations
    let resp_id = Identity::new(true);
    let mut resp_dest = Destination::new_inbound(
        Some(resp_id),
        DestinationType::Single,
        "neg162".to_string(),
        vec!["lr".to_string()],
    )
    .unwrap();
    resp_dest.set_link_cost(30.0);
    let mut fake_lr_data = vec![0xAAu8; 64];
    fake_lr_data.extend_from_slice(&[0x00, 0x01, 0xF4]);
    let mut lr_pkt = Packet::new(
        Some(resp_dest.clone()),
        fake_lr_data.clone(),
        LINKREQUEST,
        NONE,
        BROADCAST,
        HEADER_1,
        None,
        None,
        false,
        0,
    );
    lr_pkt.destination_hash = Some(resp_dest.hash.clone());
    lr_pkt.receiving_interface = Some(iface_name.to_string());
    let before_lr = Transport::interface_violation_stats(iface_name).0;
    assert!(link::Link::validate_request(&resp_dest, &fake_lr_data, &lr_pkt).is_err());
    assert!(Transport::interface_violation_stats(iface_name).0 > before_lr);

    // 5. Legacy discovery stamp (expand_rounds = 20) still accepted per 1.6.2
    let disc_mat = b"legacy-discovery-interface-announce-payload";
    let (legacy_stamp, _) = stamps::generate_stamp(
        disc_mat,
        8.0,
        InterfaceAnnouncer::WORKBLOCK_EXPAND_ROUNDS_LEGACY as usize,
    )
    .expect("legacy discovery stamp");
    let legacy_wb = stamps::stamp_workblock(
        disc_mat,
        InterfaceAnnouncer::WORKBLOCK_EXPAND_ROUNDS_LEGACY as usize,
    );
    assert!(stamps::stamp_valid(&legacy_stamp, 8.0, &legacy_wb));
    let (univ_stamp, _) = stamps::generate_stamp(
        disc_mat,
        8.0,
        InterfaceAnnouncer::WORKBLOCK_EXPAND_ROUNDS as usize,
    )
    .expect("universal discovery stamp");
    assert!(stamps::stamp_valid(&univ_stamp, 8.0, disc_mat));

    Transport::deregister_interface_stub(iface_name);
}

#[test]
fn t05_filters_hop_limiter_dstamp_persistence_and_local_path_safe_culling() {
    let _lock = SUITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = DefaultConfigGuard::new();

    // 1. Destination type filtering
    Transport::clear_destination_type_filters();
    let lxmf_nh = Destination::name_hash_from_full_name("lxmf.delivery");
    let nomad_nh = Destination::name_hash_from_full_name("nomadnetwork.node");
    assert!(Transport::destination_type_allowed(&lxmf_nh));
    assert!(Transport::block_destination_type("lxmf.delivery"));
    assert!(!Transport::destination_type_allowed(&lxmf_nh));
    Transport::clear_destination_type_filters();

    Transport::set_required_destinations_only(true);
    assert!(!Transport::destination_type_allowed(&nomad_nh));
    assert!(Transport::allow_destination_type("nomadnetwork.node"));
    assert!(Transport::destination_type_allowed(&nomad_nh));
    assert!(Transport::wants_destination_type("lxmf.delivery", b"client-1"));
    assert!(Transport::destination_type_allowed(&lxmf_nh));
    Transport::clear_destination_type_filters();

    // 2. Global + per-interface hop limiter enforcement
    Transport::set_hop_limiter(3);
    assert_eq!(Transport::hop_limiter(), 3);
    let iface_name = "test-162-hoplim";
    let mut cfg = InterfaceStubConfig::default();
    cfg.name = iface_name.to_string();
    cfg.online = Some(true);
    cfg.out = true;
    Transport::register_interface_stub_config(cfg);
    Transport::set_interface_hop_limiter(iface_name, Some(2));

    let flags = (HEADER_2 << 6) | (FLAG_UNSET << 5) | (MODE_TRANSPORT << 4) | ANNOUNCE;
    let mut hop_raw = vec![flags, 3u8];
    hop_raw.extend_from_slice(&[0x11u8; 16]);
    hop_raw.extend_from_slice(&[0x22u8; 16]);
    hop_raw.push(NONE);
    hop_raw.extend_from_slice(&[0x33u8; KEYSIZE / 8 + NAME_HASH_LENGTH / 8 + 10 + 64]);
    assert!(!Transport::inbound(hop_raw, Some(iface_name.to_string())));
    let (_, _, _, hop_hits, _) = Transport::interface_violation_stats(iface_name);
    assert!(hop_hits >= 1);
    Transport::deregister_interface_stub(iface_name);

    // 3. Atomic .dstamp persistence + corrupt recovery
    let tmp_hash = Identity::get_random_hash();
    let mat = b"atomic-dstamp-persistence-material-90-bytes-padding-padding-padding-padding-padding-pad";
    let (s, v) = stamps::generate_short_stamp(mat, 9.0, Some(5.0), None).expect("stamp");
    assert!(stamps::store_destination_stamp(&tmp_hash, &s, v));
    let loaded = stamps::load_destination_stamp(&tmp_hash, mat, 9.0).expect("load dstamp");
    assert_eq!(loaded.0, s);
    assert!((loaded.1 - v).abs() < 1e-12);
    if let Some(p) = stamps::destination_stamp_file(&tmp_hash, false) {
        std::fs::write(&p, b"\xFF\x00\x01corrupt").unwrap();
        assert!(stamps::load_destination_stamp(&tmp_hash, mat, 9.0).is_none());
        let _ = std::fs::remove_file(&p);
    }

    // 4. Local destination path (`hops == 0`) preservation under path-table culling churn
    for ifn in ["local-if", "wan-if"] {
        let mut c = InterfaceStubConfig::default();
        c.name = ifn.to_string();
        c.online = Some(true);
        c.out = true;
        Transport::register_interface_stub_config(c);
    }
    let local_hashes: Vec<Vec<u8>> = (0..5).map(|_| Identity::get_random_hash()).collect();
    let remote_hashes: Vec<Vec<u8>> = (0..2000).map(|_| Identity::get_random_hash()).collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    for h in &local_hashes {
        Transport::insert_synthetic_path(h.clone(), vec![0u8; 16], 0, "local-if", now - 10.0, false);
    }
    for (idx, h) in remote_hashes.iter().enumerate() {
        Transport::insert_synthetic_path(
            h.clone(),
            vec![0xAAu8; 16],
            ((idx % 5) + 1) as u8,
            "wan-if",
            now - 10.0 + (idx as f64) * 0.001,
            false,
        );
    }

    let before_total = Transport::path_table_len();
    assert!(before_total >= 2005);
    let evicted = Transport::cull_path_pool();
    let after_total = Transport::path_table_len();
    assert!(evicted >= 1400 && after_total < before_total);
    for h in &local_hashes {
        assert!(Transport::has_path(h));
    }
    for h in local_hashes.iter().chain(remote_hashes.iter()) {
        Transport::expire_path(h);
    }
    Transport::deregister_interface_stub("local-if");
    Transport::deregister_interface_stub("wan-if");
}

#[test]
fn t06_fuzz_10000_malformed_packets_and_concurrent_stamp_cancellation() {
    let _lock = SUITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _guard = DefaultConfigGuard::new();

    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let mut buf = [0u8; 600];
    for i in 0..10_500usize {
        let len = match i % 7 {
            0 => (next_u64() as usize) % 24,
            1 => 16 + ((next_u64() as usize) % 64),
            2 => 64,
            3 => 148 + ((next_u64() as usize) % 64),
            4 => 495 + ((next_u64() as usize) % 105),
            5 => 0,
            _ => (next_u64() as usize) % 300,
        };
        for b in &mut buf[..len] {
            *b = (next_u64() & 0xFF) as u8;
        }
        if i % 3 == 0 && len >= 20 {
            buf[0] = (buf[0] & 0xFC) | ANNOUNCE;
            buf[len - 18.min(len)] = EXTPAYLOADMARKER;
        }
        let slice = &buf[..len];

        if let Some((dst, _tid, tag, stamp)) = Transport::parse_path_request(slice) {
            if let Some(st) = stamp {
                let _ = Transport::validate_pr_stamp(dst, tag, st, 15.8);
            }
        }
        let split = len / 2;
        let _ = stamps::stamp_value(&slice[..split], &slice[split..]);
        let _ = stamps::stamp_valid(&slice[split..], 15.8, &slice[..split]);

        let mut pkt = Packet::new(None, Vec::new(), DATA, NONE, BROADCAST, HEADER_1, None, None, false, 0);
        pkt.raw = slice.to_vec();
        if pkt.unpack() && pkt.packet_type == ANNOUNCE {
            if let Some(dh) = pkt.destination_hash.as_deref() {
                let empty_bh = HashSet::new();
                let _ = Identity::validate_announce_162(
                    &pkt.data,
                    dh,
                    pkt.packet_hash.as_deref(),
                    pkt.context_flag,
                    23.5,
                    true,
                    true,
                    &empty_bh,
                );
            }
        }
        if i < 2_500 {
            let _ = Transport::inbound(slice.to_vec(), None);
        }
    }

    stamps::set_max_workers(Some(2));
    let cancel = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    let mut handles = Vec::new();
    for t in 0..6usize {
        let c = Arc::clone(&cancel);
        handles.push(std::thread::spawn(move || {
            let mat = format!("concurrent-stress-material-{t}");
            if t % 2 == 0 {
                let res = stamps::generate_stamp_with_options(
                    mat.as_bytes(),
                    99.0,
                    0,
                    14,
                    Some(0.08),
                    Some(c),
                    None,
                );
                assert!(res.is_none());
            } else {
                let res = stamps::generate_stamped_key_with_options(
                    mat.as_bytes(),
                    99.0,
                    Some(0.08),
                    Some(c),
                );
                assert!(res.is_none());
            }
        }));
    }
    std::thread::sleep(std::time::Duration::from_millis(60));
    cancel.store(true, Ordering::Release);
    for h in handles {
        h.join().expect("stamp worker thread panicked");
    }
    assert!(start.elapsed().as_secs_f64() < 2.0);
    assert_eq!(TRUNCATED_HASHLENGTH, 128);
    assert_eq!(PR_EXT_HEADERLENGTH, 2);
    assert_eq!(PR_EXT_PAYLOADLENGTH, 16);
}
