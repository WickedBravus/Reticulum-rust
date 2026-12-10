#!/usr/bin/env python3
"""
Generate exhaustive deterministic RNS 1.6.2 stamp test vectors directly from
the upstream Python RNS.Stamps reference implementation.
"""
import hashlib
import json
import os
import RNS
from RNS import Stamps

assert RNS.__version__ == "1.6.2", f"Expected RNS 1.6.2, got {RNS.__version__}"

def int_to_be33(n: int) -> str:
    return n.to_bytes(33, "big").hex()

# 1. TAB & TAB_DIGEST
tab = list(Stamps.TAB)
tab_digest = Stamps.TAB_DIGEST

# 2. Exhaustive fixed-point cost/target/bytes coverage:
#    - Every integer cost 0..=100
#    - Every single fractional index 0..=255 at representative integer tiers
#    - Key RNS 1.6.2 & LXMF 1.3.2 float constants + clamping boundaries
fp_points = set()
for i in range(0, 101):
    fp_points.add(i * 256)
for tier in (0, 1, 7, 12, 15, 23, 25, 40, 99):
    for frac in range(256):
        fp_points.add(tier * 256 + frac)

fp_vectors = []
for fp in sorted(fp_points):
    cost = fp / 256.0
    b = Stamps.cost_to_bytes(cost)
    t = Stamps.target_from_fp(fp)
    fp_vectors.append({
        "fp": fp,
        "cost": cost,
        "bytes": b.hex(),
        "roundtrip_cost": Stamps.cost_from_bytes(b),
        "target_hex": int_to_be33(t),
    })

float_costs = [
    -5.0, -0.001, 0.0, 0.001, 0.00390625, 0.5, 3.25, 8.0, 8.3, 12.5,
    13.0, 14.0, 15.8, 22.5, 23.2, 23.5, 25.0, 31.5, 40.0, 99.99609375,
    100.0, 100.5, 255.0,
]
float_vectors = []
for c in float_costs:
    # RNS Stamps.cost_to_fp clamps to [0, 100*256]
    clamped = max(0.0, min(c, 100.0))
    fp = Stamps.cost_to_fp(clamped)
    b = Stamps.cost_to_bytes(clamped)
    float_vectors.append({
        "input": c,
        "clamped_fp": fp,
        "quantized": Stamps.quantize_cost(clamped),
        "bytes": b.hex(),
        "target_hex": int_to_be33(Stamps.target_from_fp(fp)),
    })

# 3. 512 deterministic (material, stamp) SHA-256 stamp_value & stamp_valid vectors
value_vectors = []
for idx in range(512):
    mat_len = [16, 32, 48, 90][idx % 4]
    stamp_len = [14, 16, 32][idx % 3]
    material = hashlib.sha256(f"rns162-mat-{idx}".encode()).digest()
    while len(material) < mat_len:
        material += hashlib.sha256(material + bytes([idx & 0xFF])).digest()
    material = material[:mat_len]
    stamp = hashlib.sha256(f"rns162-stp-{idx}".encode()).digest()[:stamp_len]
    wb = Stamps.stamp_workblock(material, expand_rounds=0)
    val = Stamps.stamp_value(wb, stamp)
    # Also test stamp_valid at exact value, slightly below, and slightly above
    below = max(0.0, val - (1.0 / 256.0))
    above = min(100.0, val + (1.0 / 256.0))
    value_vectors.append({
        "material": material.hex(),
        "stamp": stamp.hex(),
        "value": val,
        "valid_at_value": bool(Stamps.stamp_valid(stamp, val, wb)),
        "valid_below": bool(Stamps.stamp_valid(stamp, below, wb)),
        "valid_above": bool(Stamps.stamp_valid(stamp, above, wb)),
    })

# 4. Real Python RNS 1.6.2 mined network primitives (universal non-expanded)
dest_hash = hashlib.sha256(b"vec-dest-hash").digest()[:16]
pub_key = hashlib.sha256(b"vec-pk-1").digest() + hashlib.sha256(b"vec-pk-2").digest()
name_hash = hashlib.sha256(b"vec-name").digest()[:10]
ann_material = dest_hash + pub_key + name_hash
ann_stamp, ann_val = Stamps.generate_stamp(ann_material, 10.5, expand_rounds=0, size=14)
lr_cost_bytes = Stamps.cost_to_bytes(3.25)
# RNS 1.6.2 Destination._announce layout: 0xC1 | flags(0x00) | stamp(14) | cost_bytes[1] | cost_bytes[0]
ann_ext = bytes([0xC1, 0x00]) + ann_stamp + bytes([lr_cost_bytes[1], lr_cost_bytes[0]])

pr_tag = hashlib.sha256(b"vec-pr-tag").digest()[:16]
pr_material = dest_hash + pr_tag
pr_stamp, pr_val = Stamps.generate_stamp(pr_material, 10.25, expand_rounds=0, size=14)
pr_ext = bytes([0xC1, 0x00]) + pr_stamp

ed_pub = hashlib.sha256(b"vec-ed-pub").digest()
lr_material = dest_hash + ed_pub
lr_key, lr_val = Stamps.generate_stamped_key(lr_material, 8.75)
lr_pub = lr_key[1]

# Legacy expanded workblock vector (expand_rounds=25)
leg_mat = hashlib.sha256(b"vec-legacy-wb").digest()
leg_wb = Stamps.stamp_workblock(leg_mat, expand_rounds=25)
leg_stamp, leg_val = Stamps.generate_stamp(leg_mat, 6.0, expand_rounds=25)

out = {
    "rns_version": RNS.__version__,
    "tab_digest": tab_digest,
    "tab": tab,
    "fp_vectors": fp_vectors,
    "float_vectors": float_vectors,
    "value_vectors": value_vectors,
    "primitives": {
        "announce": {
            "dest_hash": dest_hash.hex(),
            "pub_key": pub_key.hex(),
            "name_hash": name_hash.hex(),
            "stamp": ann_stamp.hex(),
            "value": ann_val,
            "link_cost": 3.25,
            "ext_payload": ann_ext.hex(),
        },
        "path_request": {
            "dest_hash": dest_hash.hex(),
            "tag": pr_tag.hex(),
            "stamp": pr_stamp.hex(),
            "value": pr_val,
            "ext_payload": pr_ext.hex(),
        },
        "link_request": {
            "dest_hash": dest_hash.hex(),
            "ed_pub": ed_pub.hex(),
            "x25519_pub": lr_pub.hex(),
            "value": lr_val,
        },
        "legacy_expanded": {
            "material": leg_mat.hex(),
            "expand_rounds": 25,
            "workblock_sha256": hashlib.sha256(leg_wb).hexdigest(),
            "stamp": leg_stamp.hex(),
            "value": leg_val,
        },
    },
}

out_path = os.path.join(os.path.dirname(__file__), "rns_162_stamp_vectors.json")
with open(out_path, "w") as f:
    json.dump(out, f, separators=(",", ":"))
print(f"Wrote {out_path}: {os.path.getsize(out_path)} bytes, {len(fp_vectors)} fp_vectors, {len(value_vectors)} value_vectors")
