//! Verification & anti-regression tests for the closed Reticulum-rust 1.6.2 upstream gaps:
//! 1. UDPInterface::get_address_for_if / get_broadcast_for_if via if-addrs
//! 2. ResourceAdvertisement `app_flag` (`a`, bit 6 = 0x40) roundtrip + Python RNS 1.6.2 wire parity
//! 3. Transport::is_blackholed(&[u8]) active / expired / unknown
//! 4. Link::channel (`LinkHandle::get_channel`, inbound `Packet::CHANNEL`, `teardown` shutdown)
//! 5. Linux abstract AF_UNIX shared-instance socket bind & connect (`\0rns/...`)
//! 6. Live Python `multiprocessing.connection.Client` + `RNS.vendor.umsgpack` RPC query over
//!    Linux abstract AF_UNIX (`\0rns/.../rpc`) and loopback TCP

use reticulum_rust::channel::MessageBase;
use reticulum_rust::interfaces::udp_interface::UdpInterface;
use reticulum_rust::link::{Link, LinkChannelOutlet, LinkHandle};
use reticulum_rust::resource::ResourceAdvertisement;
use reticulum_rust::transport::Transport;
use std::any::Any;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Default)]
struct TestChannelMsg {
    payload: Vec<u8>,
}

impl MessageBase for TestChannelMsg {
    fn msgtype(&self) -> u16 {
        0x1234
    }

    fn pack(&self) -> Vec<u8> {
        self.payload.clone()
    }

    fn unpack(&mut self, raw: &[u8]) {
        self.payload = raw.to_vec();
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

#[test]
fn udp_interface_auto_detection_resolves_loopback() {
    let addr = UdpInterface::get_address_for_if("lo");
    assert_eq!(addr, "127.0.0.1", "loopback IPv4 must resolve to 127.0.0.1");

    let bcast = UdpInterface::get_broadcast_for_if("lo");
    assert!(
        bcast.parse::<std::net::Ipv4Addr>().is_ok(),
        "loopback broadcast must be a valid IPv4 address, got {bcast}"
    );

    // Non-existent interface falls back gracefully to default addresses
    assert_eq!(
        UdpInterface::get_address_for_if("nonexistent_iface_xyz99"),
        "0.0.0.0"
    );
    assert_eq!(
        UdpInterface::get_broadcast_for_if("nonexistent_iface_xyz99"),
        "255.255.255.255"
    );
}

#[test]
fn resource_advertisement_app_flag_roundtrip_and_bit6_encoding() {
    let make_adv = |app_flag: bool| ResourceAdvertisement {
        t: 512,
        d: 512,
        n: 2,
        h: vec![0x11; 32],
        r: vec![0x22; 4],
        o: vec![0x33; 32],
        m: vec![0x44; 8],
        e: true,
        c: false,
        s: false,
        u: false,
        p: false,
        x: false,
        a: app_flag,
        f: 0,
        i: 1,
        l: 1,
        q: None,
        link: None,
    };

    let packed_true = make_adv(true).pack(0).expect("pack app_flag=true");
    let unpacked_true = ResourceAdvertisement::unpack(&packed_true).expect("unpack app_flag=true");
    assert!(unpacked_true.a);
    assert!(unpacked_true.app_flag_set());
    assert_eq!(unpacked_true.f & 0x40, 0x40, "bit 6 (0x40) must be set when a=true");
    assert!(unpacked_true.e);

    let packed_false = make_adv(false).pack(0).expect("pack app_flag=false");
    let unpacked_false = ResourceAdvertisement::unpack(&packed_false).expect("unpack app_flag=false");
    assert!(!unpacked_false.a);
    assert!(!unpacked_false.app_flag_set());
    assert_eq!(unpacked_false.f & 0x40, 0x00, "bit 6 (0x40) must be clear when a=false");
    assert!(unpacked_false.e);

    // Verify exact bit-for-bit interoperability with installed Python RNS 1.6.2 if present
    let py = "/tmp/work-162/venv/bin/python3";
    if std::path::Path::new(py).exists() {
        let hex_true: String = packed_true.iter().map(|b| format!("{b:02x}")).collect();
        let hex_false: String = packed_false.iter().map(|b| format!("{b:02x}")).collect();
        let out = std::process::Command::new(py)
            .args([
                "-c",
                &format!(
                    "import RNS; \
                     a1 = RNS.ResourceAdvertisement.unpack(bytes.fromhex('{hex_true}')); \
                     a2 = RNS.ResourceAdvertisement.unpack(bytes.fromhex('{hex_false}')); \
                     assert a1.a is True and a1.e is True and (a1.f & 0x40) == 0x40; \
                     assert a2.a is False and a2.e is True and (a2.f & 0x40) == 0; \
                     print('PY_ADV_OK')"
                ),
            ])
            .output()
            .expect("spawn python3");
        assert!(
            out.status.success(),
            "Python ResourceAdvertisement.unpack failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("PY_ADV_OK"));
    }
}

#[test]
fn transport_is_blackholed_active_and_expired() {
    let active_id = vec![0xAA; 16];
    let expired_id = vec![0xBB; 16];
    let clean_id = vec![0xCC; 16];

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();

    assert!(Transport::blackhole_identity(
        active_id.clone(),
        Some(now_secs + 3600.0),
        Some("active test".to_string()),
    ));
    assert!(Transport::blackhole_identity(
        expired_id.clone(),
        Some(now_secs - 10.0),
        Some("expired test".to_string()),
    ));

    assert!(Transport::is_blackholed(&active_id));
    assert!(!Transport::is_blackholed(&expired_id));
    assert!(!Transport::is_blackholed(&clean_id));

    // Clean up test entries
    let _ = Transport::unblackhole_identity(active_id.clone());
    let _ = Transport::unblackhole_identity(expired_id.clone());
    assert!(!Transport::is_blackholed(&active_id));
}

#[test]
fn link_channel_wiring_receive_and_teardown() {
    let id = reticulum_rust::identity::Identity::new(true);
    let dest = reticulum_rust::destination::Destination::new_inbound(
        Some(id),
        reticulum_rust::destination::DestinationType::Single,
        "testapp".to_string(),
        vec!["channel".to_string()],
    ).expect("dest");
    let mut link = Link::new_inbound(dest).expect("new_inbound");
    link.link_id = vec![0x55; 16];
    link.status = reticulum_rust::link::STATE_ACTIVE;
    let handle = LinkHandle::spawn(link);

    // get_channel creates and caches the Channel<LinkChannelOutlet>
    let ch1 = handle.get_channel().expect("get_channel succeeds on live link");
    let ch2 = handle.get_channel().expect("second get_channel returns cached clone");
    assert_eq!(ch1.mdu(), ch2.mdu());

    ch1.register_message_type::<TestChannelMsg>()
        .expect("register TestChannelMsg");
    let received_count = Arc::new(AtomicUsize::new(0));
    let received_payload: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let cnt = Arc::clone(&received_count);
    let pay = Arc::clone(&received_payload);
    ch1.add_message_handler(Arc::new(move |msg| {
        if let Some(m) = msg.as_any().downcast_ref::<TestChannelMsg>() {
            cnt.fetch_add(1, Ordering::SeqCst);
            *pay.lock().unwrap() = m.payload.clone();
            true
        } else {
            false
        }
    }));

    // Build an encoded Channel envelope frame: msgtype(2 BE) || seq(2 BE) || len(2 BE) || body
    let body = b"hello-over-link-channel";
    let mut env_raw = Vec::new();
    env_raw.extend_from_slice(&0x1234u16.to_be_bytes());
    env_raw.extend_from_slice(&0u16.to_be_bytes());
    env_raw.extend_from_slice(&(body.len() as u16).to_be_bytes());
    env_raw.extend_from_slice(body);

    ch1.receive(&env_raw);
    assert_eq!(received_count.load(Ordering::SeqCst), 1);
    assert_eq!(received_payload.lock().unwrap().as_slice(), body);

    // Ensure LinkChannelOutlet compiles & exposes link handle MDU cleanly
    let _outlet = LinkChannelOutlet::new(handle.clone());

    // Teardown via the Link actor shuts down the attached channel cleanly
    handle.teardown();
    for _ in 0..50 {
        if handle.status() == reticulum_rust::link::STATE_CLOSED {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(handle.status(), reticulum_rust::link::STATE_CLOSED);

    // After channel.shutdown(), message handlers are cleared so subsequent frames do not fire
    let mut env2 = Vec::new();
    env2.extend_from_slice(&0x1234u16.to_be_bytes());
    env2.extend_from_slice(&1u16.to_be_bytes());
    env2.extend_from_slice(&(body.len() as u16).to_be_bytes());
    env2.extend_from_slice(body);
    ch1.receive(&env2);
    assert_eq!(received_count.load(Ordering::SeqCst), 1, "shutdown must clear channel handlers");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_abstract_unix_socket_and_python_rpc_interop() {
    use reticulum_rust::interfaces::local_interface::{bind_unix_socket, connect_unix_socket};
    use reticulum_rust::py_rpc::handle_python_rpc;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    // 1. Direct Linux abstract AF_UNIX bind & connect (no filesystem entry created)
    let pid = std::process::id();
    let sock_name = format!("\0rns/test_abstract_gap_{pid}");
    let listener = bind_unix_socket(&sock_name).expect("bind abstract unix socket");

    let srv = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"PING");
        s.write_all(b"PONG").expect("write");
    });

    let mut client = connect_unix_socket(&sock_name).expect("connect abstract unix socket");
    client.write_all(b"PING").expect("write ping");
    let mut resp = [0u8; 4];
    client.read_exact(&mut resp).expect("read pong");
    assert_eq!(&resp, b"PONG");
    srv.join().expect("server thread join");

    // 2. Live Python multiprocessing.connection.Client + umsgpack RPC test
    let py = "/tmp/work-162/venv/bin/python3";
    if !std::path::Path::new(py).exists() {
        return;
    }

    let rpc_key = b"rns-162-test-rpc-secret-key-0123456789abcdef".to_vec();
    let rpc_abstract = format!("\0rns/test_py_rpc_{pid}/rpc");
    let rpc_listener = bind_unix_socket(&rpc_abstract).expect("bind abstract rpc socket");

    // Serve 3 sequential Python RPC calls (2 valid + 1 wrong-key rejection)
    let key_clone = rpc_key.clone();
    let rpc_srv = std::thread::spawn(move || {
        for _ in 0..3 {
            if let Ok((mut stream, _)) = rpc_listener.accept() {
                handle_python_rpc(&mut stream, &key_clone);
            }
        }
    });

    // Also serve 1 TCP Python RPC call on ephemeral loopback port
    let tcp_listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp rpc");
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let key_tcp = rpc_key.clone();
    let tcp_srv = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = tcp_listener.accept() {
            handle_python_rpc(&mut stream, &key_tcp);
        }
    });

    let py_script = format!(
        r#"
from multiprocessing.connection import Client
from RNS.vendor import umsgpack as mp

auth = bytes({auth_bytes:?})
addr = "\x00rns/test_py_rpc_{pid}/rpc"

# Call 1: get interface_stats over Linux abstract AF_UNIX
c1 = Client(addr, family="AF_UNIX", authkey=auth)
c1.send_bytes(mp.packb({{"get": "interface_stats"}}))
r1 = mp.unpackb(c1.recv_bytes())
c1.close()
assert isinstance(r1, dict) and "interfaces" in r1, f"bad interface_stats: {{r1}}"

# Call 2: get link_count over Linux abstract AF_UNIX
c2 = Client(addr, family="AF_UNIX", authkey=auth)
c2.send_bytes(mp.packb({{"get": "link_count"}}))
r2 = mp.unpackb(c2.recv_bytes())
c2.close()
assert isinstance(r2, int), f"bad link_count: {{r2}}"

# Call 3: wrong authkey must raise AuthenticationError
try:
    Client(addr, family="AF_UNIX", authkey=b"wrong-key")
    raise AssertionError("expected AuthenticationError")
except Exception as e:
    assert "AuthenticationError" in type(e).__name__ or "digest" in str(e).lower() or "EOF" in type(e).__name__, f"unexpected err: {{type(e)}} {{e}}"

# Call 4: get path_table over TCP loopback
c4 = Client(("127.0.0.1", {tcp_port}), family="AF_INET", authkey=auth)
c4.send_bytes(mp.packb({{"get": "path_table"}}))
r4 = mp.unpackb(c4.recv_bytes())
c4.close()
assert isinstance(r4, list), f"bad path_table: {{r4}}"

print("PY_RPC_INTEROP_OK")
"#,
        auth_bytes = String::from_utf8_lossy(&rpc_key).as_bytes(),
        pid = pid,
        tcp_port = tcp_port,
    );

    let out = std::process::Command::new(py)
        .args(["-c", &py_script])
        .output()
        .expect("run python rpc client");
    rpc_srv.join().expect("rpc server thread");
    tcp_srv.join().expect("tcp rpc server thread");

    assert!(
        out.status.success(),
        "Python RPC interop failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("PY_RPC_INTEROP_OK"));
}

#[test]
fn mode_internal_config_and_flags_parity() {
    use reticulum_rust::interfaces::interface::InterfaceMode;
    use reticulum_rust::transport::InterfaceStub;

    assert_eq!(InterfaceMode::Internal as u8, 0x07);
    assert_eq!(InterfaceStub::MODE_INTERNAL, 0x07);
    assert!(InterfaceMode::Internal.should_discover_paths());

    // Default InterfaceStub must keep announces_from_internal = None (defaults to true)
    // and announces_to_internal = None.
    let stub = InterfaceStub::default();
    assert_eq!(stub.announces_from_internal, None);
    assert_eq!(stub.announces_to_internal, None);
}
