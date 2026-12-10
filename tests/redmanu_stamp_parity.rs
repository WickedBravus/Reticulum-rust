//! Comprehensive parity test suite validating WickedBravus/Reticulum-rust
//! against @redmanu/Reticulum-rust's exhaustive Python RNS 1.6.2 fixture
//! (`tests/fixtures/redmanu_network_stamp_vectors.json`, originally generated
//! by `redmanu/Reticulum-rust` against reference `RNS 1.6.2`) plus cross-handle
//! non-blocking destination stamp deduplication and deadline checks.

use reticulum_rust::destination::{Destination, DestinationType};
use reticulum_rust::transport::Transport;
use reticulum_rust::identity::{
    AnnounceValidationResult, Identity, EXTHEADERLENGTH, EXTPAYLOADLENGTH,
};
use reticulum_rust::stamps::{
    self, cost_from_bytes, cost_to_bytes, cost_to_fp, generate_stamp_with_options,
    generate_stamped_key, quantize_cost, stamp_valid, stamp_value, target_from_fp, COST_FP,
    DESTINATION_STAMP_SIZE, STAMP_COST_CAP,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

const VECTORS_JSON: &str = include_str!("fixtures/redmanu_network_stamp_vectors.json");

fn vectors() -> serde_json::Value {
    serde_json::from_str(VECTORS_JSON).expect("valid redmanu_network_stamp_vectors.json")
}

fn unhex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn target_as_33_bytes(fp: u32) -> [u8; 33] {
    let t = target_from_fp(fp);
    let mut out = [0u8; 33];
    if t.all_pass {
        // 2^256 in 33-byte big-endian
        out[0] = 1;
    } else {
        out[1..33].copy_from_slice(&t.bytes);
    }
    out
}

#[test]
fn redmanu_every_target_matches_reference_rns_162_digest() {
    let v = vectors();
    assert_eq!(v["rns_version"].as_str(), Some("1.6.2"));

    let mut hasher = Sha256::new();
    for fp in 0..=(STAMP_COST_CAP * COST_FP) {
        hasher.update(target_as_33_bytes(fp));
    }
    let digest = to_hex(&hasher.finalize());
    assert_eq!(
        digest,
        v["primitives"]["target_digest"].as_str().unwrap(),
        "SHA-256 of all 25,601 target_from_fp(0..=25600) 33-byte targets must match RNS 1.6.2 bit-for-bit"
    );

    for pair in v["primitives"]["cost_to_fp"].as_array().unwrap() {
        let cost = pair[0].as_f64().unwrap();
        let expected_fp = pair[1].as_u64().unwrap() as u32;
        assert_eq!(
            cost_to_fp(cost),
            expected_fp,
            "cost_to_fp({cost}) mismatch"
        );
    }
}

#[test]
fn redmanu_all_1005_values_and_over_10000_verdicts_match_reference() {
    let v = vectors();
    let entries = v["primitives"]["values"].as_array().unwrap();
    assert!(entries.len() >= 1000, "expected >= 1000 value vectors");

    let mut checks = 0usize;
    for e in entries {
        let material = unhex(&e["material"]);
        let stamp = unhex(&e["stamp"]);
        let expected_fp = e["value_fp"].as_u64().unwrap() as u32;
        let got_val = stamp_value(&material, &stamp);
        assert_eq!(
            cost_to_fp(got_val),
            expected_fp,
            "stamp_value fp mismatch for stamp {}",
            to_hex(&stamp)
        );

        for (cost_val, valid_val) in e["costs"]
            .as_array()
            .unwrap()
            .iter()
            .zip(e["valid"].as_array().unwrap().iter())
        {
            let cost = cost_val.as_f64().unwrap();
            let expected_valid = valid_val.as_bool().unwrap();
            assert_eq!(
                stamp_valid(&stamp, cost, &material),
                expected_valid,
                "stamp_valid({}, {cost}) mismatch",
                to_hex(&stamp)
            );
            checks += 1;
        }
    }
    assert!(checks > 10_000, "expected >10,000 verdict checks, ran {checks}");
}

#[test]
fn redmanu_reference_announce_validates_and_tamper_fails() {
    let v = vectors();
    let a = &v["announce"];
    let raw = unhex(&a["raw"]);
    let expected_dh = unhex(&a["destination_hash"]);
    let expected_pk = unhex(&a["public_key"]);
    let expected_nh = unhex(&a["name_hash"]);
    let expected_app_data = unhex(&a["app_data"]);
    let expected_value = a["stamp_value"].as_f64().unwrap();
    let expected_lr_cost = a["link_cost"].as_f64().unwrap();
    let target_value = a["target_value"].as_f64().unwrap();

    // HEADER_1 announce layout: flags(1), hops(1), dest_hash(16), context(1), data(..)
    let context_flag = (raw[0] >> 5) & 0x01;
    let destination_hash = &raw[2..18];
    let data = &raw[19..];
    assert_eq!(destination_hash, expected_dh.as_slice());

    let empty_blackhole: HashSet<Vec<u8>> = HashSet::new();
    match Identity::validate_announce_162(
        data,
        destination_hash,
        None,
        context_flag,
        23.5, // reference DESTINATION_COST
        true,
        true,
        &empty_blackhole,
    ) {
        AnnounceValidationResult::Valid(info) => {
            assert_eq!(info.destination_hash, expected_dh);
            assert_eq!(info.public_key, expected_pk);
            assert_eq!(info.name_hash, expected_nh);
            assert_eq!(info.app_data.as_deref(), Some(expected_app_data.as_slice()));
            let sv = info.stamp_value.expect("stamp_value present");
            assert!(
                (sv - expected_value).abs() < 1e-9,
                "stamp_value {sv} != {expected_value}"
            );
            assert!(sv >= target_value, "mined at target_value {target_value}");
            let lr = info.lr_cost.expect("lr_cost present");
            assert!(
                (lr - expected_lr_cost).abs() < 1e-9,
                "lr_cost {lr} != {expected_lr_cost}"
            );
        }
        other => panic!("reference 1.6.2 announce should validate, got {other:?}"),
    }

    // Flip 1 bit inside the embedded stamp payload: must fail validation (signature & stamp).
    let mut tampered = data.to_vec();
    let at = tampered.len() - EXTPAYLOADLENGTH + EXTHEADERLENGTH;
    tampered[at] ^= 0x01;
    let res = Identity::validate_announce_162(
        &tampered,
        destination_hash,
        None,
        context_flag,
        23.5,
        true,
        true,
        &empty_blackhole,
    );
    assert!(
        !matches!(res, AnnounceValidationResult::Valid(_)),
        "tampered announce must be rejected"
    );
}

#[test]
fn redmanu_reference_path_request_validates() {
    let v = vectors();
    let p = &v["path_request"];
    let data = unhex(&p["data"]);
    let expected_dh = unhex(&p["destination_hash"]);
    let expected_tag = unhex(&p["tag"]);
    let expected_value = p["stamp_value"].as_f64().unwrap();
    let pr_value = p["pr_value"].as_f64().unwrap();

    assert!(data.len() == 48 || data.len() == 64);
    assert_eq!(&data[..16], expected_dh.as_slice());

    let ext_start = data.len() - 16;
    let tag_start = ext_start - 16;
    let tag = &data[tag_start..ext_start];
    let ext = &data[ext_start..];
    assert_eq!(tag, expected_tag.as_slice());
    assert_eq!(ext[0], 0xC1, "PR ext payload marker");
    let stamp = &ext[2..16]; // 14-byte PR stamp
    assert_eq!(stamp.len(), 14);

    let mut material = Vec::with_capacity(32);
    material.extend_from_slice(&expected_dh);
    material.extend_from_slice(&expected_tag);

    let got_val = stamp_value(&material, stamp);
    assert!(
        (got_val - expected_value).abs() < 1e-9,
        "PR stamp value {got_val} != {expected_value}"
    );
    assert!(stamp_valid(stamp, pr_value, &material));
    assert!(stamp_valid(stamp, 15.8, &material));
}

#[test]
fn redmanu_reference_link_request_key_validates() {
    let v = vectors();
    let l = &v["link_request"];
    let destination_hash = unhex(&l["destination_hash"]);
    let data = unhex(&l["data"]);
    let private_key_bytes: [u8; 32] = unhex(&l["private_key"]).try_into().expect("32-byte key");
    let expected_value = l["stamp_value"].as_f64().unwrap();
    let lr_cost = l["lr_cost"].as_f64().unwrap();

    assert_eq!(data.len(), 64 + 3);
    let pub_bytes = &data[..32];
    let sig_pub = &data[32..64];

    let derived_pub = X25519PublicKey::from(&X25519StaticSecret::from(private_key_bytes));
    assert_eq!(derived_pub.as_bytes(), pub_bytes);

    let mut material = Vec::with_capacity(48);
    material.extend_from_slice(&destination_hash);
    material.extend_from_slice(sig_pub);

    let got_val = stamp_value(&material, pub_bytes);
    assert!(
        (got_val - expected_value).abs() < 1e-9,
        "LR stamp value {got_val} != {expected_value}"
    );
    assert!(stamp_valid(pub_bytes, lr_cost, &material));
}

#[test]
fn redmanu_grid_bounds_deadline_and_key_generation() {
    assert_eq!(cost_to_fp(23.5), 6016);
    assert_eq!(cost_to_fp(15.8), 4045);
    assert_eq!(cost_to_fp(12.5), 3200);
    assert_eq!(cost_to_fp(-3.0), 0);
    assert_eq!(cost_to_fp(1000.0), 25600);
    assert_eq!(cost_to_bytes(12.5), [12, 128]);
    assert_eq!(cost_from_bytes([12, 128]), 12.5);
    assert_eq!(quantize_cost(15.8), 4045.0 / 256.0);

    // Integer costs are exact powers of two: target_from_fp(n * 256) == 2^(256 - n)
    for n in [0u32, 1, 8, 23, 100] {
        let got = target_as_33_bytes(n * COST_FP);
        let bit = 256 - n;
        let byte = 32 - (bit / 8) as usize;
        let mut expected = [0u8; 33];
        expected[byte] = 1 << (bit % 8);
        assert_eq!(got, expected, "integer cost {n}");
    }

    // Valid at own quantized value, invalid one fixed-point step above
    let material = b"value-bounds";
    for i in 0u32..200 {
        let stamp = i.to_be_bytes();
        let v_fp = cost_to_fp(stamp_value(material, &stamp));
        assert!(stamp_valid(&stamp, v_fp as f64 / COST_FP as f64, material));
        if v_fp < STAMP_COST_CAP * COST_FP {
            assert!(!stamp_valid(
                &stamp,
                (v_fp + 1) as f64 / COST_FP as f64,
                material
            ));
        }
    }

    // Stamped key generation matches X25519 derivation & validates
    let (prv, pubk, val) = generate_stamped_key(b"lr-material", 8.5).expect("stamped key");
    let derived = X25519PublicKey::from(&X25519StaticSecret::from(prv));
    assert_eq!(derived.as_bytes(), &pubk);
    assert!(val >= quantize_cost(8.5));
    assert!(stamp_valid(&pubk, 8.5, b"lr-material"));

    // Deadline honored promptly (no runaway workers)
    let t0 = Instant::now();
    let impossible = generate_stamp_with_options(
        b"deadline-test",
        60.0,
        0,
        DESTINATION_STAMP_SIZE,
        Some(0.040),
        None,
        Some(b"deadline-job"),
    );
    assert!(impossible.is_none());
    assert!(t0.elapsed() < Duration::from_secs(2));
}

#[test]
fn cross_handle_destination_stamp_dedup_and_nonblocking_announce() {
    let identity = Identity::new(true);
    let mut handle_a = Destination::new_inbound(
        Some(identity.clone()),
        DestinationType::Single,
        "redmanu_parity".to_string(),
        vec!["cross_handle_dedup".to_string()],
    )
    .expect("dest a");
    let mut handle_b = Destination::new_inbound(
        Some(identity),
        DestinationType::Single,
        "redmanu_parity".to_string(),
        vec!["cross_handle_dedup".to_string()],
    )
    .expect("dest b");
    assert_eq!(handle_a.hash, handle_b.hash);

    // Claiming a process-global job for this destination prevents handle_b from
    // spawning a duplicate job or blocking on announce(send=true).
    assert!(stamps::claim_destination_stamp_job(&handle_a.hash));
    assert!(handle_a.is_stamp_job_running());
    assert!(handle_b.is_stamp_job_running());

    // Non-blocking announce on handle_b must return immediately while handle_a's job is active.
    let t0 = Instant::now();
    let res = handle_b.announce(Some(b"hi"), false, None, None, true);
    assert!(res.is_ok());
    assert!(
        res.unwrap().is_none(),
        "in-flight job defers announce without blocking"
    );
    assert!(t0.elapsed() < Duration::from_millis(200));

    stamps::release_destination_stamp_job(&handle_a.hash);
    assert!(!handle_a.is_stamp_job_running());
    assert!(!handle_b.is_stamp_job_running());

    // Once cached via handle_a (or process-global cache), handle_b immediately sees it.
    let mut material = Vec::with_capacity(90);
    material.extend_from_slice(&handle_a.hash);
    material.extend_from_slice(&handle_a.identity.as_ref().unwrap().get_public_key().expect("pubkey"));
    material.extend_from_slice(&handle_a.name_hash);
    let (stamp, val, _rounds) = generate_stamp_with_options(
        &material,
        8.0,
        0,
        DESTINATION_STAMP_SIZE,
        Some(5.0),
        None,
        None,
    )
    .expect("fast stamp");
    struct RestoreDestVal(f64);
    impl Drop for RestoreDestVal {
        fn drop(&mut self) {
            Transport::set_destination_value(self.0);
        }
    }
    let _restore = RestoreDestVal(Transport::destination_value());
    Transport::set_destination_value(8.0);
    handle_a.set_value(8.0);
    handle_b.set_value(8.0);
    stamps::cache_destination_stamp(&handle_a.hash, &stamp, val);

    let cached_b = handle_b.cached_stamp().expect("cached lookup");
    assert_eq!(cached_b.as_deref(), Some(stamp.as_slice()));
}
