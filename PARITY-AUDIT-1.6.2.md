# Reticulum-rust Bit-by-Bit Parity Audit: v1.5.2 → v1.6.2

- **Reticulum-rust Base SHA:** `d38cbbfb34320837d0136e4af8bf451a49c13133` (`VERSION = "1.1.3"`)
- **Upstream Reference:** `markqvist/Reticulum` tag `1.6.2` (`88bbf939a8e2a3b61f2504d011cfd685c9de290c`)
- **Authoritative Spec Diff:** `git diff 1.5.2..1.6.2` across `RNS/Stamps.py`, `RNS/Identity.py`, `RNS/Destination.py`, `RNS/Packet.py`, `RNS/Link.py`, `RNS/Discovery.py`, `RNS/Reticulum.py`, `RNS/Transport.py`, `RNS/Interfaces/Interface.py`

---

## 1. Universal Stamp Workblock Format & Legacy Compatibility

| Area | Upstream `1.6.2` (`RNS/Stamps.py`) | Baseline `Reticulum-rust` (`d38cbbf`) | Parity Gap & Fix Plan |
|---|---|---|---|
| Universal Stamps module | Dedicated `RNS/Stamps.py` with fractional cost (`0.0..100.0`, 8-bit fixed-point `COST_FP=256`), 256-entry `TAB` (`MANTISSA_BITS=33`), `TAB_DIGEST` / `PRM_DIGEST` self-check, `WORKBLOCK_EXPAND_ROUNDS = 0` default (`expand_rounds == 0` returns `material` directly). | Only `src/lxstamper.rs` (integer-bit LXMF stamper with `WORKBLOCK_EXPAND_ROUNDS = 3000` default and `Vec`-allocating hash loops). | Add `src/stamps.rs` implementing exact 1.6.2 universal format with stack-only `[u8; 32]` 256-bit arithmetic, `Sha256` prefix-state cloning, zero heap allocations in inner search loops, cooperative cancellation, and explicit thread `join()`. Keep `src/lxstamper.rs` public API intact for `LXMF-rust`. |
| Fractional target & scoring | `cost_to_fp(c) = clamp(floor(c*256 + 0.5), 0, 25600)`; `target_from_fp(fp) = (TAB[f] << i) >> 33` where `(i, f) = divmod(65536 - fp, 256)`; `stamp_value(wb, stamp)` uses `lz` + 33-bit mantissa + `bisect_right(TAB, mn)` returning `0.0..256.0`. | Integer leading-zero-bit count only. | Implement bit-for-bit identical `cost_to_fp`, `cost_from_fp`, `cost_to_bytes`, `cost_from_bytes`, `quantize_cost`, `target_from_fp`, `stamp_value`, `stamp_valid` and verify against Python `rns==1.6.2` across edge/fractional vectors. |
| Key-embedded stamp grinding | `generate_stamped_key(material, cost)` generates X25519 keypairs until `SHA256(material \|\| x25519_pub) <= target`. | Missing. | Implement parallel, zero-alloc `generate_stamped_key` in `src/stamps.rs` with timeout & `AtomicBool` cancellation. |
| Discovery stamps & legacy fallback | `RNS/Discovery.py` migrated to `RNS.Stamps`, `WORKBLOCK_EXPAND_ROUNDS = 0` default; verifies incoming discovery stamps with `WORKBLOCK_EXPAND_ROUNDS` (0) first, falling back to `WORKBLOCK_EXPAND_ROUNDS_LEGACY = 20` (`expand_rounds = 20`). Float `required_value`/`value`, adds `TRANSPORT_IMPL (0xFD)`, `TRANSPORT_VERS (0xFC)`, `DST_COST (0xFB)`, `PR_COST (0xFA)`, hop check `hops > PATHFINDER_M - 1`. | Uses `LXStamper` with `WORKBLOCK_EXPAND_ROUNDS = 20`, integer `u32` values, missing `0xFA..0xFD` tags and hop check. | Migrate `src/discovery.rs` to `crate::stamps` with default `expand_rounds = 0` and legacy `expand_rounds = 20` verification fallback, plus `0xFA..0xFD` fields and hop check. |
| Atomic `.dstamp` persistence | `<storagepath>/stamps/<dest_hash_hex>.dstamp` msgpack map `{"v": 1, "stamp": bin(14), "value": f64, "generated": f64}` written via temp file + atomic `rename`. | Missing. | Implement atomic `store_destination_stamp` & `load_destination_stamp` in `src/stamps.rs` with strict error handling (no panics on corrupt/truncated files). |

---

## 2. All Four Network Stamp Primitives

| Primitive | Upstream `1.6.2` Wire & Behavior | Baseline `Reticulum-rust` | Parity Gap & Fix Plan |
|---|---|---|---|
| **1. Identity-embedded stamp** | Zero extra wire bytes: `material = sig_pub (32)`, `stamp = enc_pub (32)`. `Identity(stamp_value=...)` / `Identity.get_value()`. | `Identity::new` creates random keys only; no `get_value()`. | Add `Identity::new_stamped(value: f64)` and `Identity::get_value(&self) -> Option<f64>`. |
| **2. Destination stamp & announce `0xC1` ext payload** | `STAMPLENGTH=14`, `EXTHEADERLENGTH=2`, `LRCOSTLENGTH=2`, `EXTPAYLOADLENGTH=18`, `EXTPAYLOADMARKER=0xC1`. Material: `dest_hash(16) \|\| pub_key(64) \|\| name_hash(10)` (90B). Trailer appended to `app_data` before Ed25519 sign: `[0xC1, 0x00] \|\| stamp(14) \|\| [cost_lo, cost_hi]` (where `cost_hi` bit 7 is reserved `0x80` and bits 0..6 are integer `lr_cost <= 100`). Stripped from `app_data` after validation; `stamp`, `stamp_value`, `lr_cost` stored in known destinations. | Not implemented; `KnownDestination` only stores `public_key`, `app_data`, `last_seen`. | Implement in `src/destination.rs`, `src/identity.rs`, and `src/known_destinations.rs` (schema migration adding nullable `stamp`, `stamp_value`, `lr_cost` columns). Add `Destination::name_hash`, `stamp_material`, `target_value`, `set_value`, `set_link_cost`, `get_link_cost`, `load_or_generate_stamp`. Add `Identity::recall_stamp_value`, `Identity::recall_link_cost`. |
| **3. Path Request (PR) stamp** | `PR_LENGTH=48` (`dst(16) \|\| tid(16) \|\| tag(16)`), `PR_EXT_HEADERLENGTH=2`, `PR_EXT_PAYLOADLENGTH=16`, `PR_STAMPED_LENGTH=64` (`... \|\| [0xC1, 0x00] \|\| stamp(14)`). Material: `dst_hash(16) \|\| tag(16)` (32B). Legacy 32B untagged-tid format still parsed. `pr_stamp_cache` (bounded 256), `PR_VALUE=15.8`, `PR_COST=15.8`, `PR_STAMP_TIMEOUT=15.0`. | Emits 32B (leaf) or 48B (transport) unstamped PRs; no PR stamp validation or cache. | Always include `transport_id` in emitted PRs (or random/zeroed if absent, matching `Transport.identity.hash`), append 16B `0xC1` PR stamp when `STAMP_PRS` enabled (cached up to 256), implement `parse_path_request` (handling 32B/48B/64B) & `validate_pr_stamp` against `interface.pr_cost` with violation tracking. |
| **4. Link Request (LR) stamp** | Zero extra wire bytes: `material = dest_hash(16) \|\| sig_pub(32)` (48B), `stamp = enc_pub(32)`. Initiator recalls `lr_cost` (or `LR_COST=12.5` if `ALWAYS_STAMP_LRS`), grinds X25519 keypair with `LINK_STAMP_TIMEOUT=15.0` (teardown reason `STAMP_FAILURE=0x04` on timeout/failure). Responder `validate_request` enforces `owner.get_link_cost()` when `LR_STAMPS_ENFORCED`. | Unstamped random X25519 keypair; no `STAMP_FAILURE` reason; no responder stamp check. | Implement initiator LR stamp grinding (cancellable on teardown), `REASON_STAMP_FAILURE = 0x04`, and responder enforcement in `src/link.rs` with violation tracking. |

---

## 3. Default Enforcement, Filtering, Throttling & Queues (`1.6.1`–`1.6.2`)

| Feature | Upstream `1.6.2` | Baseline `Reticulum-rust` | Parity Gap & Fix Plan |
|---|---|---|---|
| `1.6.2` stamp defaults | `STAMPS_ENABLED=True`, `STAMPS_ENFORCED=True`, `LR_STAMPS_ENFORCED=True`, `STAMP_DESTINATIONS=True`, `STAMP_PRS=True`, `STAMP_LRS=True`, `ALWAYS_STAMP_LRS=True`; `DESTINATION_COST=23.5`, `DESTINATION_VALUE=25.0`, `PR_COST=15.8`, `PR_VALUE=15.8`, `LR_COST=12.5`, `LINK_COST_CAP=40.0`, `STAMP_COST_CAP=100.0`. | None of these settings exist. | Add `StampConfig` / `Transport` global atomic/locked settings initialized to exact `1.6.2` defaults and parsed from `[stamps]` in `src/reticulum.rs` (`enforce_stamps`, `stamp_destinations`, `stamp_prs`, `always_stamp_lrs`, `destination_cost`, `destination_value`, `pr_cost`, `pr_value`, `lr_cost`, `lr_stamp_timeout`, `pr_stamp_timeout`, `max_workers`, `worker_niceness`). |
| `[filter]` & destination type filtering | `required_only`, `ignored_types` (`name_hash` list), `allowed_types` (`name_hash` list), global `hop_limiter`. | Missing. | Parse `[filter]` in `src/reticulum.rs`, enforce destination type hash allow/block/required-only filtering & global/per-interface `hop_limiter` in `Transport::inbound`. |
| Per-interface `1.6.2` settings & violation counters | `hop_limiter`, `destination_cost`, `pr_cost`, `MAX_HELD_ANNOUNCES = 64` (down from 256), `protocol_violations`, `ifac_violations`, `packet_filter_hits`, `hop_limiter_hits`, `afrxc`, `frxb`, `ftxb`. | `MAX_HELD_ANNOUNCES = 256`; no per-interface cost/hop overrides or violation counters. | Update `Interface` (`src/interfaces/interface.rs`), `InterfaceStub` & `InterfaceStubConfig` (`src/transport.rs`), and `synthesize_interface` (`src/reticulum.rs`). |
| Local announce timebase throttling/dedup | `Destination.announce_timebase`: if `!path_response && send && now_secs <= announce_timebase`, defer once by 2.5s or drop if already deferred (`timebase_deferred_waiting`). | Missing. | Implement in `src/destination.rs`. |
| `HEADER_1` announce MTU guard | `Packet::pack()` checks `raw.len() + 16 <= mtu` for `ANNOUNCE` + `HEADER_1` so downstream transport header insertion cannot exceed MTU. | Only checks `raw.len() <= mtu`. | Add `+ TRUNCATED_HASHLENGTH/8` check in `src/packet.rs`. |
| Early `announce_prefilter` & `blocked_interfaces` dedup | Pre-filters stale/inferior announces before Ed25519 signature verification; tracks `blocked_interfaces` (`IDX_AT_DEDUP_IFS`) on queued announces so rebroadcasts aren't echoed to interfaces that already delivered them. | Validates every uncached announce immediately; no `blocked_interfaces` on `Packet` or `announce_table`. | Add `blocked_interfaces` to `Packet` and `announce_table`, and implement `announce_prefilter` before signature verification in `Transport::inbound`. |
| Configurable inbound queue lengths | `INBOUND_DA_QUEUE_LENGTH`, `INBOUND_AN_QUEUE_LENGTH`, `INBOUND_PR_QUEUE_LENGTH`, `INBOUND_IL_QUEUE_LENGTH` parsed from `[reticulum]`. | Direct synchronous `inbound()` without bounded per-category queue metrics/caps. | Parse queue lengths from `[reticulum]` and enforce bounded admission / queue accounting in `Transport`. |

---

## 4. Memory, Culling & Cache Parity (`1.6.0`–`1.6.2`)

| Feature | Upstream `1.6.2` | Baseline `Reticulum-rust` | Parity Gap & Fix Plan |
|---|---|---|---|
| Announce validation caches | `Identity.announce_valid_cache` (max `384`) & `announce_invalid_cache` (max `384`), FIFO-bounded, storing `(stamp_value, lr_cost, stripped_app_data)` so per-interface `destination_cost` is re-checked on cache hit; reset on blackhole updates. | `TransportState::validated_announce_hashes` grows up to `hashlist_maxsize / 2` (500k entries!) with no invalid cache and no per-interface cost re-check. | Implement exact bounded (384/384) `announce_valid_cache` & `announce_invalid_cache` in `src/identity.rs`, reset on blackhole changes, and cap `validated_announce_hashes` / remove redundant bloat. |
| Path usage tracking & pool culling | `PATH_TIMEOUT = 7d`, `REVERSE_TIMEOUT = 3m` (down from `8m`), `UNUSED_PATH_LINGER = 1.75h`, `UNUSED_PATH_LINGER_LEAF = 12m`, `PATH_POOL_UNUSED_MAX = 1536`, `PATH_POOL_UNUSED_MIN = 512`, `PATH_POOL_USED_TARGET = 2048`, `PATH_SLOW_BITRATE = 25000`, `PATH_SLOW_LINGER_FACTOR = 10`. Tracks `used: f64` timestamp per path (updated on outbound/forwarded/link/responsive). | `REVERSE_TIMEOUT = 8m`; no `used` field on `PathEntry`; no unused-linger or pool-size culling; unbounded `path_table` & `announce_rate_table` growth under floods. | Add `used: f64` to `PathEntry`, update `REVERSE_TIMEOUT = 180.0`, implement `1.6.2` unused-linger and pool-cap culling in `Transport::jobs()` plus bounded `announce_rate_table` pruning. |
| **1.6.1 Critical Fix: Protect local paths (`hops == 0`)** | Never evict paths with `hops == 0` during expiry, unused linger, unused pool trim, or pending link failure path expiry. | No `hops == 0` guard in expiry or culling. | Strictly guard all culling, expiry, and link-failure expiry paths against evicting `hops == 0` local destination paths (with dedicated anti-regression unit & stress tests). |
| Tunnel table culling | `TUNNEL_RECONNECT_WINDOW = 10m`; cull stale tunnels disconnected longer than reconnect window and expired paths inside tunnels. | Only culls tunnels after `DESTINATION_TIMEOUT` (7d). | Track `disconnected_at` on tunnel entries and cull per `TUNNEL_RECONNECT_WINDOW` (600s) and per-path expiry. |
| `AES256_BLOCKSIZE` & MDU parity | `Token.AES256_BLOCKSIZE = 16`; `Packet.ENCRYPTED_MDU` & `Link.MDU` reference `AES256_BLOCKSIZE`. | Uses `AES128_BLOCKSIZE` (numerically 16). | Export `AES256_BLOCKSIZE = 16` in `src/identity.rs` and reference it in `src/packet.rs` & `src/link.rs`. |

---

## 5. FFI & Downstream Compatibility (`LXMF-rust` & `Retichat-ios`)

- All existing `pub extern "C" fn rns_*` functions in `src/cffi.rs`, Rust handle APIs in `src/ffi.rs`, and `src/lxstamper.rs` public symbols are preserved without breaking signature changes.
- Optional additive C FFI hooks added cleanly for `1.6.2` stamp inspection and configuration:
  - `rns_version()` -> returns `"1.6.2"`
  - `rns_stamps_set_enforced(enforced: i32)` / `rns_stamps_get_enforced() -> i32`
  - `rns_stamps_set_costs(dest_cost: f64, dest_value: f64, pr_cost: f64, pr_value: f64, lr_cost: f64)`
  - `rns_identity_recall_stamp_value(dest_hash, len) -> f64`
  - `rns_identity_recall_link_cost(dest_hash, len) -> f64`
  - `rns_destination_set_value(dest_handle, value: f64) -> i32`
  - `rns_destination_set_link_cost(dest_handle, cost: f64) -> i32`
