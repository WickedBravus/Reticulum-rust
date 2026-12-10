//! Live RNS 1.6.2 wire interop binary for testing against real Python `rnsd 1.6.2`
//! (and Rust `rnsd 1.6.2`) over TCP, UDP, and multi-hop transport relays.

use std::io::Write;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use reticulum_rust::destination::{Destination, DestinationType, ALLOW_ALL};
use reticulum_rust::identity::{full_hash, Identity};
use reticulum_rust::link::{
    Link, LinkHandle, RequestReceipt, ACCEPT_ALL as ACCEPT_ALL_RESOURCES, MODE_AES256_CBC,
};
use reticulum_rust::packet::Packet;
use reticulum_rust::resource::{AutoCompressOption, Resource, ResourceData, ResourceStatus};
use reticulum_rust::reticulum::Reticulum;
use reticulum_rust::transport::Transport;

const APP_NAME: &str = "interop162";
const ASPECT: &str = "node";

fn compressible_payload(kb: usize) -> Vec<u8> {
    let total = kb * 1024;
    let mut out = Vec::with_capacity(total);
    let mut seq: u32 = 0;
    while out.len() < total {
        let block = format!("RETICULUM-1.6.2-INTEROP-BLOCK-{seq:06}-AAAAAAAAAAAAAAAA\n");
        let rem = total - out.len();
        out.extend_from_slice(&block.as_bytes()[..rem.min(block.len())]);
        seq += 1;
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    reticulum_rust::hexrep(&full_hash(data), false)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") if args.len() >= 3 => {
            let lr_cost: f64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0.0);
            run_server(PathBuf::from(&args[2]), lr_cost);
        }
        Some("client") if args.len() >= 4 => {
            let req_path = args.get(4).map(|s| s == "1").unwrap_or(false);
            let res_kb: usize = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(64);
            run_client(PathBuf::from(&args[2]), &args[3], req_path, res_kb);
        }
        Some("relay") if args.len() >= 3 => {
            run_relay(PathBuf::from(&args[2]));
        }
        _ => {
            eprintln!("Usage: interop_162 <server|client|relay> ...");
            std::process::exit(2);
        }
    }
}

fn run_relay(config_dir: PathBuf) {
    Reticulum::init(
        Some(config_dir),
        Some(reticulum_rust::LOG_WARNING),
        None,
        None,
        false,
        None,
    )
    .expect("Reticulum init failed");
    println!("RELAY_READY");
    let _ = std::io::stdout().flush();
    loop {
        thread::sleep(Duration::from_millis(250));
        let paths = Transport::path_table_len();
        let ifaces = Transport::online_interface_names();
        let mut total_v: u64 = 0;
        let mut total_afrxc: u64 = 0;
        for name in ifaces {
            let (v, _, _, _, a) = Transport::interface_violation_stats(&name);
            total_v += v;
            total_afrxc += a;
        }
        println!("RELAY_STATS paths={paths} violations={total_v} afrxc={total_afrxc}");
        let _ = std::io::stdout().flush();
    }
}

fn run_server(config_dir: PathBuf, lr_cost: f64) {
    Reticulum::init(
        Some(config_dir),
        Some(reticulum_rust::LOG_WARNING),
        None,
        None,
        false,
        None,
    )
    .expect("Reticulum init failed");

    let id = Identity::new(true);
    let mut dest = Destination::new_inbound(
        Some(id),
        DestinationType::Single,
        APP_NAME.to_string(),
        vec![ASPECT.to_string()],
    )
    .expect("create destination");

    if lr_cost > 0.0 {
        dest.set_link_cost(lr_cost);
    }

    dest.register_request_handler(
        "/ping162".to_string(),
        Some(Arc::new(
            |_path, data, _req_id, _identity, _link, _requested_at| {
                let inner = rmpv::decode::read_value(&mut std::io::Cursor::new(data))
                    .ok()
                    .and_then(|v| v.as_slice().map(|s| s.to_vec()))
                    .unwrap_or_else(|| data.to_vec());
                let mut reply = b"PONG162:".to_vec();
                reply.extend_from_slice(&inner);
                let mut encoded = Vec::new();
                let _ = rmpv::encode::write_value(&mut encoded, &rmpv::Value::Binary(reply));
                encoded
            },
        )),
        ALLOW_ALL,
        None,
        true,
    )
    .expect("register request handler");

    dest.set_link_established_callback(Some(Arc::new(|link: LinkHandle| {
        println!(
            "SERVER_LINK_ESTABLISHED id={}",
            reticulum_rust::hexrep(&link.link_id(), false)
        );
        let _ = std::io::stdout().flush();

        let echo_link = link.clone();
        link.set_packet_callback(Some(Arc::new(move |data: &[u8], _pkt: &Packet| {
            let mut reply = b"ECHO:".to_vec();
            reply.extend_from_slice(data);
            let _ = echo_link.send_packet(&reply);
            println!("SERVER_PKT bytes={}", data.len());
            let _ = std::io::stdout().flush();
        })));

        link.set_resource_strategy(ACCEPT_ALL_RESOURCES);
        link.set_resource_callbacks(
            None,
            None,
            Some(Arc::new(|resource: Arc<Mutex<Resource>>| {
                let data = resource
                    .lock()
                    .ok()
                    .and_then(|r| r.data.clone())
                    .unwrap_or_default();
                println!(
                    "SERVER_RESOURCE bytes={} sha256={}",
                    data.len(),
                    sha256_hex(&data)
                );
                let _ = std::io::stdout().flush();
            })),
        );
    })));

    Transport::register_destination(dest.clone());

    let _ = dest.announce(Some(b"rust-162-server"), false, None, None, true);
    let _ = dest.announce(Some(b"rust-162-server"), false, None, None, true);
    let sv = dest.stamp_value.unwrap_or(0.0);
    println!(
        "SERVER_READY dest={} stamp_value={:.4} lr_cost={:.2}",
        reticulum_rust::hexrep(&dest.hash, false),
        sv,
        lr_cost
    );
    let _ = std::io::stdout().flush();

    loop {
        thread::sleep(Duration::from_secs(2));
        let _ = dest.announce(Some(b"rust-162-server"), false, None, None, true);
    }
}

fn run_client(config_dir: PathBuf, dest_hex: &str, request_path: bool, resource_kb: usize) {
    Reticulum::init(
        Some(config_dir),
        Some(reticulum_rust::LOG_WARNING),
        None,
        None,
        false,
        None,
    )
    .expect("Reticulum init failed");

    let dest_hash = reticulum_rust::decode_hex(dest_hex).expect("invalid dest hex");

    if request_path {
        Transport::request_path(&dest_hash, None, None, None, None);
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut pr_retried = false;
    while !Transport::has_path(&dest_hash) {
        if Instant::now() > deadline {
            eprintln!("CLIENT_FAIL timeout waiting for path to {dest_hex}");
            std::process::exit(1);
        }
        if request_path
            && !pr_retried
            && deadline.saturating_duration_since(Instant::now()) < Duration::from_secs(25)
        {
            Transport::request_path(&dest_hash, None, None, None, None);
            pr_retried = true;
        }
        thread::sleep(Duration::from_millis(100));
    }

    let hops = Transport::path_hops(&dest_hash).unwrap_or(255);
    let recalled_id = Identity::recall(&dest_hash).expect("recalled identity missing");
    let recalled_sv = Identity::recall_stamp_value(&dest_hash).unwrap_or(0.0);
    let recalled_lr = Identity::recall_link_cost(&dest_hash).unwrap_or(0.0);
    println!("CLIENT_PATH hops={hops} stamp_value={recalled_sv:.4} lr_cost={recalled_lr:.2}");
    let _ = std::io::stdout().flush();

    let out_dest = Destination::new_outbound(
        Some(recalled_id),
        DestinationType::Single,
        APP_NAME.to_string(),
        vec![ASPECT.to_string()],
    )
    .expect("create outbound dest");

    let (est_tx, est_rx) = mpsc::channel::<()>();
    let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>();

    let link = LinkHandle::spawn(
        Link::new_outbound(out_dest, MODE_AES256_CBC).expect("create outbound link"),
    );
    let est_tx = Arc::new(Mutex::new(Some(est_tx)));
    link.set_link_established_callback(Some(Arc::new(move |_| {
        if let Some(tx) = est_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
    })));
    link.set_packet_callback(Some(Arc::new(move |data: &[u8], _pkt: &Packet| {
        let _ = pkt_tx.send(data.to_vec());
    })));
    link.initiate().expect("initiate stamped link");

    est_rx
        .recv_timeout(Duration::from_secs(25))
        .expect("stamped link establishment timed out");

    link.send_packet(b"hello-link-162").expect("send link packet");
    let echo = pkt_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("link packet echo timed out");
    assert_eq!(echo, b"ECHO:hello-link-162", "unexpected link echo");

    let (req_tx, req_rx) = mpsc::channel::<Result<Vec<u8>, &'static str>>();
    let ok_tx = req_tx.clone();
    let fail_tx = req_tx;
    let mut req_payload = Vec::new();
    let _ = rmpv::encode::write_value(
        &mut req_payload,
        &rmpv::Value::Binary(b"payload-162".to_vec()),
    );
    let sent = link.request(
        "/ping162".to_string(),
        req_payload,
        Some(Arc::new(move |receipt: RequestReceipt| {
            let _ = ok_tx.send(Ok(receipt.response.unwrap_or_default()));
        })),
        Some(Arc::new(move |_receipt: RequestReceipt| {
            let _ = fail_tx.send(Err("request failed"));
        })),
        None,
    );
    assert!(sent.is_ok(), "link.request send failed");
    let raw_reply = req_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("request timed out")
        .expect("request failed");
    let req_reply = rmpv::decode::read_value(&mut std::io::Cursor::new(&raw_reply))
        .ok()
        .and_then(|v| v.as_slice().map(|s| s.to_vec()))
        .unwrap_or(raw_reply);
    assert_eq!(req_reply, b"PONG162:payload-162", "unexpected request reply");

    let payload = compressible_payload(resource_kb);
    let expected_sha = sha256_hex(&payload);
    let (res_tx, res_rx) = mpsc::channel::<bool>();
    let res_tx = Arc::new(Mutex::new(res_tx));
    let resource = Resource::new_internal(
        Some(ResourceData::Bytes(payload)),
        link.clone(),
        None,
        false,
        AutoCompressOption::Enabled,
        Some(Arc::new(move |r: Arc<Mutex<Resource>>| {
            let ok = r
                .lock()
                .map(|g| g.status == ResourceStatus::Complete)
                .unwrap_or(false);
            let _ = res_tx.lock().unwrap().send(ok);
        })),
        None,
        None,
        1,
        None,
        None,
        false,
        0,
        None,
    )
    .expect("create resource");
    Resource::advertise_shared(Arc::new(Mutex::new(resource)));
    let res_ok = res_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("resource transfer timed out");
    assert!(res_ok, "resource transfer did not complete cleanly");

    let snap = link.snapshot().ok();
    let rtt = snap.and_then(|s| s.rtt).unwrap_or(0.0);
    println!(
        "CLIENT_OK hops={hops} rtt={rtt:.4} req=ok pkt=ok resource_kb={resource_kb} sha256={expected_sha}"
    );
    let _ = std::io::stdout().flush();

    thread::sleep(Duration::from_millis(300));
    link.teardown();
    thread::sleep(Duration::from_millis(150));
}
