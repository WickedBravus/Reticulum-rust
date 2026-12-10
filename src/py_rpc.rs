//! Python `multiprocessing.connection` + MessagePack RPC server compatibility.
//!
//! Enables stock Python Reticulum clients (`rnstatus`, `rnpath`, `lxmd`, etc.)
//! to authenticate and query a Rust `rnsd` shared instance over Linux abstract
//! `\0rns/<name>/rpc` sockets or loopback TCP (`127.0.0.1:37429`).

use crate::transport::{get_state_snapshot, Transport};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rmpv::Value;
use sha2::Sha256;
use std::io::{Cursor, Read, Write};

const CHALLENGE: &[u8] = b"#CHALLENGE#";
const WELCOME: &[u8] = b"#WELCOME#";
const FAILURE: &[u8] = b"#FAILURE#";
const SHA256_PREFIX: &[u8] = b"{SHA256}";
const MESSAGE_LENGTH: usize = 20;
const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

/// Compact, zero-dependency RFC 1321 MD5 for Python `multiprocessing.connection`
/// HMAC-MD5 challenge compatibility (Python 3.8-3.11 default).
pub(crate) fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub(crate) fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = md5(key);
        k_block[..16].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    for b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = md5(&inner);

    let mut outer = [0u8; 80];
    for (i, b) in k_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..80].copy_from_slice(&inner_hash);
    md5(&outer)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn send_bytes<S: Write>(stream: &mut S, data: &[u8]) -> std::io::Result<()> {
    let len = (data.len() as u32).to_be_bytes();
    stream.write_all(&len)?;
    stream.write_all(data)?;
    stream.flush()
}

fn recv_bytes<S: Read>(stream: &mut S, max_len: usize) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Python RPC frame exceeds limit",
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn deliver_challenge<S: Read + Write>(stream: &mut S, authkey: &[u8]) -> std::io::Result<()> {
    let mut nonce = [0u8; MESSAGE_LENGTH];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let mut msg = Vec::with_capacity(CHALLENGE.len() + MESSAGE_LENGTH);
    msg.extend_from_slice(CHALLENGE);
    msg.extend_from_slice(&nonce);
    send_bytes(stream, &msg)?;

    let response = recv_bytes(stream, 256)?;
    let expected_md5 = hmac_md5(authkey, &nonce);
    let expected_sha256 = hmac_sha256(authkey, &nonce);

    let ok = ct_eq(&response, &expected_md5)
        || ct_eq(&response, &expected_sha256)
        || (response.starts_with(SHA256_PREFIX)
            && ct_eq(&response[SHA256_PREFIX.len()..], &expected_sha256));

    if ok {
        send_bytes(stream, WELCOME)?;
        Ok(())
    } else {
        let _ = send_bytes(stream, FAILURE);
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Python RPC authentication failed",
        ))
    }
}

fn answer_challenge<S: Read + Write>(stream: &mut S, authkey: &[u8]) -> std::io::Result<()> {
    let message = recv_bytes(stream, 256)?;
    if !message.starts_with(CHALLENGE) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Expected #CHALLENGE# from Python RPC client",
        ));
    }
    let payload = &message[CHALLENGE.len()..];
    if let Some(rest) = payload.strip_prefix(SHA256_PREFIX) {
        let digest = hmac_sha256(authkey, rest);
        let mut reply = Vec::with_capacity(SHA256_PREFIX.len() + digest.len());
        reply.extend_from_slice(SHA256_PREFIX);
        reply.extend_from_slice(&digest);
        send_bytes(stream, &reply)?;
    } else {
        let digest = hmac_md5(authkey, payload);
        send_bytes(stream, &digest)?;
    }
    let welcome = recv_bytes(stream, 256)?;
    if welcome != WELCOME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Python RPC client rejected challenge response",
        ));
    }
    Ok(())
}

/// Handle a Python `multiprocessing.connection` RPC session on an already-accepted stream.
pub fn handle_python_rpc<S: Read + Write>(stream: &mut S, rpc_key: &[u8]) {
    if deliver_challenge(stream, rpc_key).is_err() {
        return;
    }
    if answer_challenge(stream, rpc_key).is_err() {
        return;
    }

    let raw_call = match recv_bytes(stream, MAX_FRAME_LEN) {
        Ok(b) => b,
        Err(_) => return,
    };

    let call = match rmpv::decode::read_value(&mut Cursor::new(&raw_call)) {
        Ok(v) => v,
        Err(_) => return,
    };

    let response = dispatch_python_call(&call);
    let mut encoded = Vec::new();
    if rmpv::encode::write_value(&mut encoded, &response).is_ok() {
        let _ = send_bytes(stream, &encoded);
    }
}

fn map_get<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    for (k, v) in map {
        if k.as_str() == Some(key) {
            return Some(v);
        }
    }
    None
}

fn value_bytes(val: &Value) -> Option<Vec<u8>> {
    match val {
        Value::Binary(b) => Some(b.clone()),
        Value::String(s) => s.as_str().map(|st| st.as_bytes().to_vec()),
        _ => None,
    }
}

fn dispatch_python_call(call: &Value) -> Value {
    let entries = match call.as_map() {
        Some(m) => m,
        None => return Value::Nil,
    };

    if let Some(get_val) = map_get(entries, "get").and_then(|v| v.as_str()) {
        return match get_val {
            "interface_stats" => build_interface_stats(),
            "path_table" => {
                let max_hops = map_get(entries, "max_hops").and_then(|v| v.as_u64()).map(|n| n as u8);
                build_path_table(max_hops)
            }
            "rate_table" => build_rate_table(),
            "known_destinations" => Value::from(crate::identity::Identity::known_destinations_count() as u64),
            "next_hop" => map_get(entries, "destination_hash")
                .and_then(value_bytes)
                .and_then(|h| Transport::next_hop(&h))
                .map(Value::Binary)
                .unwrap_or(Value::Nil),
            "next_hop_if_name" => map_get(entries, "destination_hash")
                .and_then(value_bytes)
                .and_then(|h| Transport::next_hop_interface(&h))
                .map(Value::from)
                .unwrap_or(Value::Nil),
            "first_hop_timeout" => Value::F64(crate::transport::PATH_REQUEST_TIMEOUT),
            "lowest_interface_bitrate" => Value::Nil,
            "medium_path_timeout" => Value::F64(crate::transport::PATH_REQUEST_TIMEOUT),
            "link_count" | "active_link_count" => {
                let snap = get_state_snapshot();
                Value::from(snap.link_table_len as u64)
            }
            "link_distribution" => Value::Map(Vec::new()),
            "packet_rssi" => map_get(entries, "packet_hash")
                .and_then(value_bytes)
                .and_then(|h| {
                    get_state_snapshot()
                        .local_client_rssi_cache
                        .into_iter()
                        .find(|(k, _)| k == &h)
                        .map(|(_, v)| v)
                })
                .map(Value::F64)
                .unwrap_or(Value::Nil),
            "packet_snr" => map_get(entries, "packet_hash")
                .and_then(value_bytes)
                .and_then(|h| {
                    get_state_snapshot()
                        .local_client_snr_cache
                        .into_iter()
                        .find(|(k, _)| k == &h)
                        .map(|(_, v)| v)
                })
                .map(Value::F64)
                .unwrap_or(Value::Nil),
            "packet_q" => map_get(entries, "packet_hash")
                .and_then(value_bytes)
                .and_then(|h| {
                    get_state_snapshot()
                        .local_client_q_cache
                        .into_iter()
                        .find(|(k, _)| k == &h)
                        .map(|(_, v)| v)
                })
                .map(Value::F64)
                .unwrap_or(Value::Nil),
            "blackholed_identities" => build_blackholed_identities(),
            "is_blackholed" => {
                let bh = map_get(entries, "identity_hash")
                    .and_then(value_bytes)
                    .map(|h| Transport::is_blackholed(&h))
                    .unwrap_or(false);
                Value::Boolean(bh)
            }
            "profiling_results" => Value::Nil,
            _ => Value::Nil,
        };
    }

    if let Some(drop_val) = map_get(entries, "drop").and_then(|v| v.as_str()) {
        return match drop_val {
            "path" => {
                let ok = map_get(entries, "destination_hash")
                    .and_then(value_bytes)
                    .map(|h| Transport::expire_path(&h))
                    .unwrap_or(false);
                Value::Boolean(ok)
            }
            "all_via" => {
                let mut dropped = 0u64;
                if let Some(via) = map_get(entries, "destination_hash").and_then(value_bytes) {
                    let snap = get_state_snapshot();
                    for (dest_hash, deque) in snap.path_table {
                        if deque.iter().any(|e| e.next_hop == via) && Transport::expire_path(&dest_hash) {
                            dropped += 1;
                        }
                    }
                }
                Value::from(dropped)
            }
            "announce_queues" => {
                let _ = Transport::drop_announce_queues();
                Value::Boolean(true)
            }
            _ => Value::Nil,
        };
    }

    Value::Nil
}

fn build_interface_stats() -> Value {
    let snap = get_state_snapshot();
    let ifaces: Vec<Value> = snap
        .interfaces
        .into_iter()
        .map(|i| {
            let iface_hash = crate::identity::full_hash(i.name.as_bytes());
            let short_name = i
                .name
                .split('[')
                .nth(1)
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&i.name)
                .to_string();
            let iface_type = i
                .name
                .split('[')
                .next()
                .unwrap_or("Interface")
                .to_string();
            Value::Map(vec![
                (Value::from("name"), Value::from(i.name)),
                (Value::from("short_name"), Value::from(short_name)),
                (Value::from("hash"), Value::Binary(iface_hash)),
                (Value::from("type"), Value::from(iface_type)),
                (Value::from("rxb"), Value::from(i.rxb)),
                (Value::from("txb"), Value::from(i.txb)),
                (Value::from("rxs"), Value::F64(i.current_rx_speed)),
                (Value::from("txs"), Value::F64(i.current_tx_speed)),
                (Value::from("incoming_announce_frequency"), Value::F64(0.0)),
                (Value::from("outgoing_announce_frequency"), Value::F64(0.0)),
                (Value::from("incoming_pr_frequency"), Value::F64(0.0)),
                (Value::from("outgoing_pr_frequency"), Value::F64(0.0)),
                (Value::from("held_announces"), Value::from(0u64)),
                (Value::from("announce_queue"), Value::from(i.announce_queue.len() as u64)),
                (Value::from("status"), Value::Boolean(i.online && !i.detached)),
                (Value::from("mode"), Value::from(i.mode as u64)),
                (Value::from("bitrate"), i.bitrate.map(|b| Value::from(b as u64)).unwrap_or(Value::Nil)),
                (Value::from("clients"), Value::Nil),
                (Value::from("out"), Value::Boolean(i.out)),
                (Value::from("in"), Value::Boolean(true)),
                (Value::from("mtu"), i.hw_mtu.map(|v| Value::from(v as u64)).unwrap_or(Value::Nil)),
                (Value::from("tunnel_id"), i.tunnel_id.map(Value::Binary).unwrap_or(Value::Nil)),
                (Value::from("announces_to_internal"), i.announces_to_internal.map(Value::Boolean).unwrap_or(Value::Nil)),
                (Value::from("txdrp"), Value::from(0u64)),
                (Value::from("txbuffered"), Value::from(0u64)),
                (Value::from("txstalled"), Value::Boolean(false)),
                (Value::from("arxc"), Value::from(0u64)),
                (Value::from("atxc"), Value::from(0u64)),
                (Value::from("arxs"), Value::F64(0.0)),
                (Value::from("atxs"), Value::F64(0.0)),
                (Value::from("prxc"), Value::from(0u64)),
                (Value::from("ptxc"), Value::from(0u64)),
                (Value::from("prxs"), Value::F64(0.0)),
                (Value::from("ptxs"), Value::F64(0.0)),
                (Value::from("afrxc"), Value::from(i.afrxc)),
                (Value::from("frxb"), Value::from(i.frxb)),
                (Value::from("ftxb"), Value::from(i.ftxb)),
                (Value::from("frxs"), Value::F64(0.0)),
                (Value::from("ftxs"), Value::F64(0.0)),
                (Value::from("protocol_violations"), Value::from(i.protocol_violations)),
                (Value::from("ifac_violations"), Value::from(i.ifac_violations)),
                (Value::from("packet_filter_hits"), Value::from(i.packet_filter_hits)),
                (Value::from("hop_limiter_hits"), Value::from(i.hop_limiter_hits)),
                (Value::from("rem_dst_cost"), i.destination_cost.map(Value::F64).unwrap_or(Value::Nil)),
                (Value::from("rem_pr_cost"), i.pr_cost.map(Value::F64).unwrap_or(Value::Nil)),
            ])
        })
        .collect();

    let transport_id = Transport::transport_identity_hash();
    Value::Map(vec![
        (Value::from("interfaces"), Value::Array(ifaces)),
        (Value::from("rxb"), Value::from(snap.traffic_rxb)),
        (Value::from("txb"), Value::from(snap.traffic_txb)),
        (Value::from("rxs"), Value::F64(snap.speed_rx)),
        (Value::from("txs"), Value::F64(snap.speed_tx)),
        (Value::from("transport_id"), transport_id.map(Value::Binary).unwrap_or(Value::Nil)),
        (Value::from("transport_uptime"), Value::Nil),
        (Value::from("probe_responder"), Value::Nil),
    ])
}

fn build_path_table(max_hops: Option<u8>) -> Value {
    let snap = get_state_snapshot();
    let mut entries = Vec::new();
    for (hash, deque) in snap.path_table {
        for e in deque {
            if let Some(limit) = max_hops {
                if e.hops > limit {
                    continue;
                }
            }
            entries.push(Value::Map(vec![
                (Value::from("hash"), Value::Binary(hash.clone())),
                (Value::from("timestamp"), Value::F64(e.timestamp)),
                (Value::from("via"), Value::Binary(e.next_hop)),
                (Value::from("hops"), Value::from(e.hops as u64)),
                (Value::from("expires"), Value::F64(e.expires)),
                (
                    Value::from("interface"),
                    Value::from(e.receiving_interface.unwrap_or_default()),
                ),
            ]));
        }
    }
    Value::Array(entries)
}

fn build_rate_table() -> Value {
    let snap = get_state_snapshot();
    let entries: Vec<Value> = snap
        .announce_rate_table
        .into_iter()
        .map(|(hash, e)| {
            Value::Map(vec![
                (Value::from("hash"), Value::Binary(hash)),
                (Value::from("last"), Value::F64(e.last)),
                (Value::from("rate_violations"), Value::from(e.rate_violations as u64)),
                (Value::from("blocked_until"), Value::F64(e.blocked_until)),
                (
                    Value::from("timestamps"),
                    Value::Array(e.timestamps.into_iter().map(Value::F64).collect()),
                ),
            ])
        })
        .collect();
    Value::Array(entries)
}

fn build_blackholed_identities() -> Value {
    let snap = get_state_snapshot();
    let entries: Vec<(Value, Value)> = snap
        .blackholed_identities
        .into_iter()
        .map(|(hash, entry)| {
            let val = Value::Map(vec![
                (Value::from("source"), Value::Binary(entry.source)),
                (Value::from("until"), entry.until.map(Value::F64).unwrap_or(Value::Nil)),
                (Value::from("reason"), entry.reason.map(Value::from).unwrap_or(Value::Nil)),
            ]);
            (Value::Binary(hash), val)
        })
        .collect();
    Value::Map(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1321_md5_vectors() {
        assert_eq!(crate::hexrep(&md5(b""), false), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(crate::hexrep(&md5(b"abc"), false), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            crate::hexrep(&md5(b"message digest"), false),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn rfc2202_hmac_md5_vector() {
        let key = [0x0bu8; 16];
        let digest = hmac_md5(&key, b"Hi There");
        assert_eq!(crate::hexrep(&digest, false), "9294727a3638bb1c13f48ef8158bfc9d");
    }
}
