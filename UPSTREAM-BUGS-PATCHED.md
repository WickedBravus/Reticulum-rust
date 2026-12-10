# Upstream Bugs & Architectural Defects Patched During `Reticulum-rust` `1.5.2 -> 1.6.2` Port

**Base Repository:** `https://github.com/jrl290/Reticulum-rust` at commit `d38cbbfb34320837d0136e4af8bf451a49c13133`  
**Target Spec:** `https://github.com/markqvist/Reticulum` `v1.6.2` (`88bbf939a8e2a3b61f2504d011cfd685c9de290c`)  
**Upgraded Branch:** `rns-1.6.2` on `https://github.com/WickedBravus/Reticulum-rust`

---

## 1. Patched Upstream Bugs & Memory/Concurrency Defects

### Bug #1 (CRITICAL — Live Wire Failure): `UDPInterface` Permanently Registered Offline
- **File & Line:** `src/reticulum.rs:1931-1958` (interacts with `src/transport.rs:2070`)
- **Symptom:** Any node configured with `type = UDPInterface` successfully bound the UDP socket and spawned its receiver thread (`UdpInterface::start_server()` set `interface.base.online = true`), yet **100% of outbound packets/announces were silently dropped** and never transmitted over UDP.
- **Root Cause:** In `Reticulum::configure_interfaces`, the `"TCPServerInterface"` branch propagated `stub_config.online = Some(interface.base.online);` before calling `Transport::register_interface_stub_config(stub_config)`. The `"UDPInterface"` branch omitted that line, leaving `stub_config.online = None`. Inside `Transport::interface_stub_from_config` (`src/transport.rs:2070`), `iface.online = config.online.unwrap_or(false)` marked every `UDPInterface` permanently `online = false`.
- **Fix Applied:** Added `stub_config.online = Some(interface.base.online);` in the `"UDPInterface"` branch of `src/reticulum.rs` immediately after `apply_interface_stub_to_base`.
- **Verification:** Confirmed via live bidirectional `UDPInterface` loopback test (`S4` in `run_live_interop.py`) passing stamped announces, Links, encrypted packets, and a 32 KB compressed Resource between Rust and Python `rns==1.6.2` with exact SHA-256 verification.

---

### Bug #2 (HIGH — Severe Memory Bloat): 10x Enum Size Amplification in `AnnounceEntryValue` (~28 KB per Announce!)
- **File & Line:** `src/transport.rs:764-775` (constructors at lines `3396`, `7439`)
- **Symptom:** Profiling `rnsd` under a 1,000-announce burst via `/proc/<pid>/smaps` revealed a linear **~26.7–31.5 MB** RSS jump in a single heap arena (~28 KB per ~250-byte announce—a >100x amplification!). On an iOS Notification Service Extension (~24 MB Jetsam limit) or a Raspberry Pi 4 transport hub receiving thousands of WAN announces, this causes premature OOM / Jetsam termination.
- **Root Cause:** `TransportState::announce_table` and `held_announces` store `Vec<AnnounceEntryValue>` (10 elements per entry). Variant `AnnounceEntryValue::Packet(Packet)` stored `Packet` **inline** without indirection. Because `Packet` embeds `Option<Destination>` + `Option<PacketReceipt>` + 15+ `Option<Vec<u8>>` fields (`size_of::<Packet>()` is multi-KB), Rust padded **all 10 enum slots** (`Timestamp`, `RetransmitTimeout`, `Retries`, `Hops`, `BlockRebroadcasts`, etc.) to the full size of `Packet`—wasting ~25+ KB on every single announce table entry and cloning that entire padded vector into `held_announces`.
- **Fix Applied:** Boxed the variant as `AnnounceEntryValue::Packet(Box<Packet>)` and wrapped the two construction sites in `Box::new(packet.clone())`. Deref coercion kept all read sites clean and zero-overhead.
- **Measured Impact (identical 1,000-announce burst + 256 KB Resource relay):**
  - 1,000-announce burst RSS delta: **`+26.71 MB` -> `+10.54 MB`** (**-60.5%**)
  - Peak `VmHWM`: **`48.89 MB` -> `34.38 MB`** (**-29.7%**)
  - Steady-state post-relay RSS: **`45.62 MB` -> `29.85 MB`** (**-34.6%**, and **-49.5%** vs Python `rnsd 1.6.2`'s `59.09 MB`)

---

### Bug #3 (MEDIUM — Embedded/Pi 4/iOS Memory & SD-Card Wear): Unbounded SQLite Page Cache & WAL Size
- **File & Line:** `src/known_destinations.rs:153-162`
- **Symptom:** Under a 1,000-announce burst, `known_destinations.sqlite3-wal` grew to 4.0 MB and SQLite retained its default ~8 MB page cache (`cache_size = -2000` pages), adding unnecessary RSS pressure on iOS NSE and write amplification on Raspberry Pi 4 SD cards.
- **Fix Applied:** Configured `PRAGMA cache_size=-1024; PRAGMA wal_autocheckpoint=256;` in `KnownDestinationsStore::open_db`, capping SQLite's page cache at 1 MB and auto-checkpointing WAL every 256 pages (~1 MB). Also added non-destructive `ALTER TABLE` migrations for 1.6.2 columns (`stamp`, `stamp_value`, `lr_cost`) so pre-1.6.2 databases upgrade seamlessly.

---

### Bug #4 (MEDIUM — Wire Parity): Path Request Oversized Legacy Tag Truncation
- **File & Line:** `src/transport.rs` (`Transport::parse_path_request`)
- **Symptom:** Legacy path requests longer than 48 bytes (but not matching the 64-byte `0xC1` stamped PR layout) were rejected instead of truncating the tag to 16 bytes as upstream `RNS/Transport.py:4211-4214` does, breaking legacy compatibility and upstream test `an_oversized_tag_is_truncated_to_sixteen_bytes_and_dedupes`.
- **Fix Applied:** Matched `RNS/Transport.py:4211-4214` exact branching: 64-byte `0xC1` stamped PRs parse `(dst, Some(tid), tag, Some(stamp))`; non-64B payloads `> 32B` slice `tag = &data[32..min(48, len)]`.

---

### Bug #5 (MEDIUM — Concurrency/DoS Safety on Pi 4 & iOS): Unbounded Stamp-Worker Thread Fan-Out
- **File & Line:** `src/stamps.rs` (`WorkerBudgetGuard`, `set_max_workers`)
- **Symptom:** Under RNS `1.6.2` (where destination stamps cost `25.0`, PR stamps `15.8`, and LR stamps `12.5` by default), concurrent stamp generation calls naively spawning `available_parallelism()` threads per call would create `N_jobs * N_cpus` CPU-bound threads, causing severe thread thrashing on 4-core Raspberry Pi 4 and watchdog/thermal kills on iOS.
- **Fix Applied:** Implemented a global `WorkerBudgetGuard` semaphore bounding total concurrent stamp worker threads across the entire process (configurable via `[stamps] max_workers` or C FFI `rns_stamps_set_max_workers(u32)`), executing single-worker budgets inline with zero thread spawn overhead, plus cooperative `AtomicBool` cancellation and deadline enforcement.

---

### Bug #6 (LOW — Compiler Hygiene): Pre-Existing Dead-Code & Unused Warnings
- **Files:** `src/resource.rs`, `src/link.rs`, `src/transport.rs`, `src/known_destinations.rs`, `src/interfaces/tcp_interface.rs`, `src/ffi.rs:1156`
- **Symptom:** Baseline `jrl290/Reticulum-rust` (`d38cbbf`) emitted 9 compiler warnings under `cargo build --no-default-features --release` (and additional unused warnings when `serial` / `post-interface` features were off).
- **Fix Applied:** Cleaned all unused/dead-code warnings across modified files (and gated test-only `ResponseWait::violations` in `src/ffi.rs:1156` with `#[cfg(test)]`), achieving **0 compiler warnings** on `--lib`, `--test`, and `--release --bin rnsd`.

---

## 2. Notable Pre-Existing Upstream Gaps Documented (Not Patched in This Pass — Keep in Mind When Porting)

These pre-existing architectural differences in `jrl290/Reticulum-rust` were observed during testing and are documented honestly so downstream porters aren't surprised:

1. **`Link::channel` is a placeholder (`src/link.rs:2057`):** `pub channel: Option<()>` is not yet wired to `src/channel.rs` on `Link`/`LinkHandle` (though `rnsd` transparently relays Python `Channel` packets across multi-hop links, verified in Scenario `S3`).
2. **Local Shared-Instance Unix Socket & RPC Protocol Differ from Python `rnsd` (`src/reticulum.rs:85-125, 1397-1401`):**
   - On Linux, `LocalServerInterface` binds a filesystem Unix socket (`<config_dir>/rns_<name>.sock`) rather than Python RNS's Linux abstract AF_UNIX namespace (`\0rns/default`). For Python `lxmd` <-> Rust `rnsd` interop, use `shared_instance_type = tcp` (`127.0.0.1:37428`).
   - RPC uses length-prefixed MessagePack (`rmp_serde`) rather than Python `multiprocessing.connection` HMAC+pickle, so stock Python `rnstatus` cannot query Rust `rnsd` without a MsgPack client.
3. **`UDPInterface` `device = ...` Broadcast Auto-Detection (`src/interfaces/udp_interface.rs:106-127`):** `get_address_for_if()` and `get_broadcast_for_if()` are placeholder stubs returning `"0.0.0.0"` / `"255.255.255.255"`; always specify explicit `listen_ip` / `forward_ip` in configs until wired to `if-addrs`.
4. **Pre-Existing Clippy Style Lints in Untouched Modules:** Untouched upstream files (`src/buffer.rs`, `src/channel.rs`, `src/config.rs`, `src/discovery.rs`, etc.) carry pre-existing clippy style warnings; all newly authored 1.6.2 code (`src/stamps.rs`, `tests/rns_162_parity.rs`, `examples/interop_162.rs`, `examples/bench_stamps.rs`) passes `cargo clippy` with **0 warnings**.

---

## 3. Note on Container Crashes/Hangs During Virtualized Builds

None of the container hangs during development were runtime crashes in `Reticulum-rust`. All 3 were strictly **build/sandbox infrastructure limits**:
1. Writing Cargo's ~400+ MB `target/debug` inside AI Studio's FUSE-synced `/app/applet` directory choked the workspace file-sync daemon -> resolved permanently by setting `CARGO_TARGET_DIR=/tmp/rns-target`.
2. Running parallel `cargo test` in unoptimized debug mode before adding `WorkerBudgetGuard` caused multiple tests to grind `25.0` stamps (~33M SHA-256 iterations each) concurrently in debug mode -> resolved via `WorkerBudgetGuard` + `TestStampGuard`.
3. Building `--release` at `-O3 -j 4` across `libsqlite3-sys` + `pyo3` + 15k-line `transport.rs` exceeded the container's 4 GiB RAM / 0 swap ceiling -> resolved permanently via `-j 2`, `CARGO_PROFILE_RELEASE_OPT_LEVEL=2`, `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`.

---

## 3. Previously Documented Upstream Gaps — Now Closed (Follow-Up Pass)

All four pre-existing upstream gaps previously noted in Section 2 have now been cleanly resolved, verified with anti-regression tests against stock Python `RNS 1.6.2`, and verified under `cargo clippy --no-default-features --all-targets -- -D warnings` (0 warnings):

1. **`Link::channel` Wired (`src/link.rs`, `src/channel.rs`)**:
   - Replaced placeholder `pub channel: Option<()>` with `pub channel: Option<Channel<LinkChannelOutlet>>`.
   - Implemented `LinkChannelOutlet` (with lock-free `AtomicU64` RTT and `AtomicUsize` MDU caches to eliminate actor self-deadlock during `LinkMsg::GetChannel` -> `Channel::new` initialization), `LinkHandle::get_channel()`, `LinkHandle::send_channel_packet()`, inbound `Packet::CHANNEL` (`0x0E`) decrypt + `prove_packet` + `channel.receive()`, and `channel.shutdown()` in `Link::teardown()`.
2. **Linux Abstract `AF_UNIX` Shared Instance & Python `multiprocessing.connection` RPC (`src/interfaces/local_interface.rs`, `src/py_rpc.rs`, `src/reticulum.rs`)**:
   - On Linux, `LocalServerInterface` and `LocalClientInterface` now bind/connect Linux abstract `AF_UNIX` sockets (`\0rns/<name>` and `\0rns/<name>/rpc`) matching Python RNS `1.6.2` bit-for-bit.
   - Added zero-extra-dependency `src/py_rpc.rs` implementing CPython `multiprocessing.connection` mutual `#CHALLENGE#` auth (HMAC-MD5 + `{SHA256}` HMAC-SHA256) and MessagePack RPC dispatch (`interface_stats`, `path_table`, `rate_table`, `link_count`, `next_hop`, `next_hop_if_name`, `first_hop_timeout`, `drop_path`, `drop_all_via`, `drop_announce_queues`, `is_blackholed`, `blackholed_identities`, `blackhole_identity`, `unblackhole_identity`, `known_destinations`), auto-detected alongside native Rust MsgPack RPC.
   - Verified live against Python `multiprocessing.connection.Client` + `RNS.vendor.umsgpack` over both Linux abstract `AF_UNIX` and loopback TCP.
3. **`UDPInterface` `device = ...` Broadcast Auto-Detection (`src/interfaces/udp_interface.rs`)**:
   - Replaced placeholder `"0.0.0.0"` / `"255.255.255.255"` stubs in `get_address_for_if()` and `get_broadcast_for_if()` with real `if_addrs::get_if_addrs()` IPv4 interface lookup and subnet broadcast calculation.
4. **RNS `1.6.2` `Resource` `app_flag` (`0x40`) & `Transport::is_blackholed()` (`src/resource.rs`, `src/transport.rs`)**:
   - Added `Resource.app_flag`, `ResourceAdvertisement.a` (bit 6 / `0x40` of `f`), `app_flag_set()`, `new_internal_with_app_flag()`, and zero-allocation `Transport::is_blackholed(&[u8]) -> bool` required by `LXMF 1.3.2`.
   - Verified `ResourceAdvertisement::pack()` -> Python `RNS.ResourceAdvertisement.unpack()` bit-for-bit parity.
5. **Zero Clippy Warnings & Trimmed Dependencies (`Cargo.toml`, `src/*.rs`)**:
   - Gated `tokio` under the optional `serial` feature and `windows-sys` under `[target.'cfg(windows)'.dependencies]`, eliminating unused-dependency warnings and shrinking non-BLE Linux/iOS builds.
   - Fixed all 27 default-deny clippy errors (`inherent_to_string_shadow_display` across 8 interfaces, `not_unsafe_ptr_arg_deref` in `src/cffi.rs`) and all remaining warnings (`cargo clippy --no-default-features --all-targets -- -D warnings` = **0 warnings**).
   - Verified **325/325** lib unit tests + **6/6** `rns_162_parity` + **5/5** `rns_162_gaps` (**336/336 total**) passing in `--release`.
