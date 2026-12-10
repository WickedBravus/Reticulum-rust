//! Release-mode stamp throughput and memory/culling soak benchmark binary.

use std::time::Instant;

use reticulum_rust::identity::Identity;
use reticulum_rust::stamps;
use reticulum_rust::transport::{InterfaceStubConfig, Transport};

fn read_rss_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let num = rest.split_whitespace().next().unwrap_or("0");
            return num.parse().unwrap_or(0);
        }
    }
    0
}

fn read_hwm_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next().unwrap_or("0");
            return num.parse().unwrap_or(0);
        }
    }
    0
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "all".to_string());

    if mode == "stamps" || mode == "all" {
        let mat = b"reticulum-1.6.2-benchmark-material-vector-0123456789abcdef";

        // 1. Universal stamp cost 16.0 (5 runs)
        let mut total_16 = 0.0f64;
        for i in 0..5u32 {
            let mut m = mat.to_vec();
            m.extend_from_slice(&i.to_le_bytes());
            let t0 = Instant::now();
            let (s, v) = stamps::generate_stamp(&m, 16.0, 0).expect("cost 16 stamp");
            total_16 += t0.elapsed().as_secs_f64();
            assert!(stamps::stamp_valid(&s, 16.0, &m));
            assert!(v >= 16.0);
        }
        let avg_16_ms = (total_16 / 5.0) * 1000.0;
        let hps_16 = 2.0f64.powf(16.0) / (total_16 / 5.0);
        println!("BENCH_STAMP_16 avg_ms={avg_16_ms:.2} est_hps={hps_16:.0}");

        // 2. Destination short stamp cost 20.0 (3 runs)
        let mut total_20 = 0.0f64;
        for i in 0..3u32 {
            let mut m = mat.to_vec();
            m.extend_from_slice(&i.to_le_bytes());
            let t0 = Instant::now();
            let (s, v) =
                stamps::generate_short_stamp(&m, 20.0, Some(30.0), None).expect("cost 20 stamp");
            total_20 += t0.elapsed().as_secs_f64();
            assert!(stamps::stamp_valid(&s, 20.0, &m));
            assert!(v >= 20.0);
        }
        let avg_20_ms = (total_20 / 3.0) * 1000.0;
        let hps_20 = 2.0f64.powf(20.0) / (total_20 / 3.0);
        println!("BENCH_STAMP_20 avg_ms={avg_20_ms:.2} est_hps={hps_20:.0}");

        // 3. Real RNS 1.6.2 default destination value 25.0 (1 run)
        let t0 = Instant::now();
        let (s25, v25) =
            stamps::generate_short_stamp(mat, 25.0, Some(60.0), None).expect("cost 25.0 stamp");
        let dt_25_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let hps_25 = 2.0f64.powf(25.0) / (dt_25_ms / 1000.0);
        assert!(stamps::stamp_valid(&s25, 25.0, mat));
        println!("BENCH_STAMP_25 ms={dt_25_ms:.2} val={v25:.2} est_hps={hps_25:.0}");

        // 4. LR X25519 stamped key cost 12.5 (5 runs)
        let mut total_lr = 0.0f64;
        let mut total_attempts = 0u64;
        for i in 0..5u32 {
            let mut m = mat.to_vec();
            m.extend_from_slice(&i.to_le_bytes());
            let t0 = Instant::now();
            let (_prv, pubk, v, attempts) =
                stamps::generate_stamped_key_with_options(&m, 12.5, Some(15.0), None)
                    .expect("cost 12.5 key");
            total_lr += t0.elapsed().as_secs_f64();
            total_attempts += attempts;
            assert!(stamps::stamp_valid(&pubk, 12.5, &m));
            assert!(v >= 12.5);
        }
        let avg_lr_ms = (total_lr / 5.0) * 1000.0;
        let keys_per_sec = (total_attempts as f64) / total_lr;
        println!(
            "BENCH_KEYSTAMP_12_5 avg_ms={avg_lr_ms:.2} attempts={total_attempts} keys_per_sec={keys_per_sec:.0}"
        );

        // 5. 50,000 stamp verifications
        let t0 = Instant::now();
        let mut valid_cnt = 0usize;
        for _ in 0..50_000usize {
            if stamps::stamp_valid(&s25, 23.5, mat) {
                valid_cnt += 1;
            }
        }
        let dt_ver_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let ver_per_sec = 50_000.0 / (dt_ver_ms / 1000.0);
        assert_eq!(valid_cnt, 50_000);
        println!("BENCH_VERIFY_50K ms={dt_ver_ms:.2} ver_per_sec={ver_per_sec:.0}");
    }

    if mode == "soak" || mode == "all" {
        for ifn in ["local-soak", "wan-soak"] {
            let mut c = InterfaceStubConfig::default();
            c.name = ifn.to_string();
            c.online = Some(true);
            c.out = true;
            Transport::register_interface_stub_config(c);
        }
        let local_hashes: Vec<Vec<u8>> = (0..10).map(|_| Identity::get_random_hash()).collect();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        for h in &local_hashes {
            Transport::insert_synthetic_path(h.clone(), vec![0u8; 16], 0, "local-soak", now, false);
        }
        let rss_start = read_rss_kb();
        let mut cycle_rss = Vec::new();
        for cycle in 1..=5usize {
            for j in 0..2_000usize {
                let h = Identity::get_random_hash();
                Transport::insert_synthetic_path(
                    h,
                    vec![0xBB; 16],
                    ((j % 6) + 1) as u8,
                    "wan-soak",
                    now + (cycle as f64) * 10.0 + (j as f64) * 0.001,
                    false,
                );
            }
            let evicted = Transport::cull_path_pool();
            let remain = Transport::path_table_len();
            for h in &local_hashes {
                assert!(Transport::has_path(h), "local path lost in soak cycle {cycle}");
            }
            let rss = read_rss_kb();
            cycle_rss.push(rss);
            println!(
                "SOAK_CYCLE cycle={cycle} evicted={evicted} remaining_paths={remain} rss_kb={rss} hwm_kb={}",
                read_hwm_kb()
            );
        }
        println!(
            "SOAK_SUMMARY start_rss_kb={rss_start} c1_kb={} c5_kb={} delta_c1_c5_kb={} hwm_kb={}",
            cycle_rss[0],
            cycle_rss[4],
            (cycle_rss[4] as i64) - (cycle_rss[0] as i64),
            read_hwm_kb()
        );
    }
}
