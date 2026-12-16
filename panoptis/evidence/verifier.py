"""Independent verifier for exported PANOPTIS evidence (TO-026).

Standard library only, and no PANOPTIS imports: copy this one file anywhere and run

    python verifier.py bundle.json [--expect-head SEQ:SEGMENT_HASH]
    python verifier.py --proof proof.json

A bundle (``panoptis protect evidence export``) holds a tenant's sealed segments and
their observations exactly as stored. The verifier recomputes everything itself:

* every payload's SHA-256 against the recorded ``payload_sha256``;
* every leaf (version 1: id, payload hash, idempotency key, tenant; version 2: the whole
  envelope), every segment's Merkle root, observation count, first/last ids and hash;
* the hash chain from the genesis value through every segment, without gaps;
* optionally, that a head known from elsewhere (an earlier export, a signed audit token)
  is still part of the chain, so a chain cut back or rewritten below it is rejected.

A proof file (``panoptis protect evidence proof``) is checked the same way for one record:
its leaf from the envelope, the path to the Merkle root, and the segment hash.

Exit status 0 means valid; 1 means tampered, incomplete or malformed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from typing import Any

GENESIS = "0" * 64
FORMAT = "agentwatch.evidence.bundle/1"
MULTIPROOF_FORMAT = "agentwatch.evidence.multiproof/1"
MAX_MULTIPROOF_BYTES = 2 * 1024 * 1024
MAX_MULTIPROOF_RECORDS = 500
MAX_MULTIPROOF_PROOF_NODES = 4096
ENVELOPE_FIELDS = (
    "obs_id",
    "tenant_id",
    "sensor_type",
    "sensor_version",
    "sensor_instance",
    "source_kind",
    "source_seq",
    "idempotency_key",
    "observed_at",
    "received_at",
    "clock",
    "content_type",
    "payload_sha256",
    "declared_ids",
    "redaction",
    "sampling",
)


def _h(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def leaf(obs: dict[str, Any], version: int) -> str:
    if version == 1:
        return _h(
            f"leaf|{obs['obs_id']}|{obs['payload_sha256']}|{obs['idempotency_key']}|{obs['tenant_id']}"
        )
    env = {k: obs.get(k) for k in ENVELOPE_FIELDS}
    return _h("leaf2|" + json.dumps(env, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return _h("empty")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_h(f"node|{level[i]}|{level[i + 1]}") for i in range(0, len(level), 2)]
    return level[0]


def segment_hash(tenant: str, seq: int, root: str, prev: str, n: int, version: int) -> str:
    tag = "segment" if version == 1 else f"segment{version}"
    return _h(f"{tag}|{tenant}|{seq}|{root}|{prev}|{n}")


def verify_bundle(
    bundle: dict[str, Any], expected_head: dict[str, Any] | None = None
) -> dict[str, Any]:
    errors: list[str] = []
    if not isinstance(bundle, dict) or bundle.get("format") != FORMAT:
        return {"ok": False, "errors": [f"not a PANOPTIS evidence bundle ({FORMAT})"]}
    tenant = bundle.get("tenant_id")
    segments = bundle.get("segments") or []
    observations = bundle.get("observations") or []
    by_segment: dict[str, list[dict[str, Any]]] = {}
    for o in observations:
        by_segment.setdefault(str(o.get("segment_id")), []).append(o)
    prev = GENESIS
    checked = 0
    for i, seg in enumerate(segments, 1):
        sid = seg.get("segment_id")
        version = int(seg.get("leaf_version") or 1)
        if seg.get("seq") != i:
            errors.append(f"segment {sid}: sequence gap (expected seq {i})")
        if seg.get("tenant_id") != tenant:
            errors.append(f"segment {sid}: tenant mismatch")
        if seg.get("prev_segment_hash") != prev:
            errors.append(f"segment {sid}: chain broken")
        expect = segment_hash(
            str(tenant),
            int(seg.get("seq") or 0),
            str(seg.get("merkle_root")),
            str(seg.get("prev_segment_hash")),
            int(seg.get("n_obs") or 0),
            version,
        )
        if expect != seg.get("segment_hash"):
            errors.append(f"segment {sid}: segment hash mismatch")
        prev = seg.get("segment_hash")
        if seg.get("purged_at"):
            by_segment.pop(str(sid), None)
            continue
        rows = sorted(by_segment.pop(str(sid), []), key=lambda o: o.get("obs_id", ""))
        checked += len(rows)
        if len(rows) != seg.get("n_obs"):
            errors.append(
                f"segment {sid}: expected {seg.get('n_obs')} observations, found {len(rows)}"
            )
        if rows and (
            rows[0].get("obs_id") != seg.get("first_obs")
            or rows[-1].get("obs_id") != seg.get("last_obs")
        ):
            errors.append(f"segment {sid}: first/last observation mismatch")
        for o in rows:
            if o.get("tenant_id") != tenant:
                errors.append(f"observation {o.get('obs_id')}: tenant mismatch")
            body = o.get("payload")
            if not isinstance(body, str) or _h(body) != o.get("payload_sha256"):
                errors.append(f"observation {o.get('obs_id')}: payload hash mismatch")
        if merkle_root([leaf(o, version) for o in rows]) != seg.get("merkle_root"):
            errors.append(f"segment {sid}: merkle root mismatch")
    for sid, rows in by_segment.items():
        errors.append(
            f"{len(rows)} observation(s) belong to segment {sid}, which is not in the chain"
        )
    head = (
        {"seq": segments[-1]["seq"], "segment_hash": segments[-1]["segment_hash"]}
        if segments
        else None
    )
    if head != bundle.get("head"):
        errors.append("the bundle's declared head is not the last segment")
    if expected_head:
        have = next((s for s in segments if s.get("seq") == int(expected_head["seq"])), None)
        if have is None:
            errors.append(
                f"chain truncated: expected head segment {expected_head['seq']} is missing"
            )
        elif have.get("segment_hash") != expected_head.get("segment_hash"):
            errors.append(
                f"chain rewritten: segment {expected_head['seq']} differs from the expected head"
            )
    return {
        "ok": not errors,
        "tenant_id": tenant,
        "segments": len(segments),
        "observations": checked,
        "head": head,
        "errors": errors,
    }


def verify_proof(proof: dict[str, Any]) -> dict[str, Any]:
    """One record: leaf from its envelope, path to the Merkle root, and the segment hash."""
    errors: list[str] = []
    version = int(proof.get("leaf_version") or 1)
    env = proof.get("envelope")
    leaf_value = proof.get("leaf")
    if version >= 2:
        if not isinstance(env, dict):
            return {"ok": False, "errors": ["a version-2 proof needs the record envelope"]}
        if env.get("obs_id") != proof.get("obs_id"):
            errors.append("the envelope is not the proved record")
        leaf_value = leaf(env, version)
        if leaf_value != proof.get("leaf"):
            errors.append("the record does not hash to the proved leaf")
    acc = str(leaf_value)
    for sibling, side in proof.get("proof") or []:
        acc = _h(f"node|{sibling}|{acc}") if side == "L" else _h(f"node|{acc}|{sibling}")
    if acc != proof.get("merkle_root"):
        errors.append("the inclusion path does not lead to the segment's Merkle root")
    seg = proof.get("segment") or {}
    if seg:
        expect = segment_hash(
            str(seg.get("tenant_id")),
            int(seg.get("seq") or 0),
            str(proof.get("merkle_root")),
            str(seg.get("prev_segment_hash")),
            int(seg.get("n_obs") or 0),
            version,
        )
        if expect != proof.get("segment_hash"):
            errors.append("segment hash mismatch")
    return {
        "ok": not errors,
        "obs_id": proof.get("obs_id"),
        "segment_id": proof.get("segment_id"),
        "errors": errors,
    }


def _merkle_levels(leaves: list[str]) -> list[list[str]]:
    if not leaves:
        return [[_h("empty")]]
    levels: list[list[str]] = [list(leaves)]
    while len(levels[-1]) > 1:
        cur = list(levels[-1])
        if len(cur) % 2:
            cur.append(cur[-1])
        levels.append([_h(f"node|{cur[i]}|{cur[i + 1]}") for i in range(0, len(cur), 2)])
    return levels


def build_multiproof(
    tenant_id: str,
    segments: list[dict[str, Any]],
    observations: list[dict[str, Any]],
    obs_ids: list[str],
    checkpoint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a compact shared-sibling multi-record proof anchored to a checkpoint."""
    if not obs_ids:
        raise ValueError("obs_ids must not be empty")
    if len(set(obs_ids)) != len(obs_ids):
        raise ValueError("duplicate obs_ids are not allowed")
    if len(obs_ids) > MAX_MULTIPROOF_RECORDS:
        raise ValueError(f"obs_ids exceeds MAX_MULTIPROOF_RECORDS ({MAX_MULTIPROOF_RECORDS})")

    ordered_segs = sorted(segments, key=lambda s: int(s.get("seq", 0)))
    obs_by_seg: dict[str, list[dict[str, Any]]] = {}
    obs_lookup: dict[str, dict[str, Any]] = {}
    for obs in observations:
        oid = str(obs.get("obs_id", ""))
        obs_lookup[oid] = obs
        obs_by_seg.setdefault(str(obs.get("segment_id")), []).append(obs)

    missing = [oid for oid in obs_ids if oid not in obs_lookup]
    if missing:
        raise ValueError(f"missing observations: {', '.join(missing)}")

    selected_set = set(obs_ids)
    shared_nodes: dict[str, str] = {}
    proved_segments: list[dict[str, Any]] = []
    proved_records: list[dict[str, Any]] = []

    max_selected_seq = 0
    for seg in ordered_segs:
        sid = str(seg["segment_id"])
        seg_rows = sorted(obs_by_seg.get(sid, []), key=lambda o: str(o.get("obs_id", "")))
        selected_indices = [idx for idx, row in enumerate(seg_rows) if row.get("obs_id") in selected_set]
        if not selected_indices:
            continue
        seq = int(seg["seq"])
        max_selected_seq = max(max_selected_seq, seq)
        version = int(seg.get("leaf_version") or 1)
        leaves = [leaf(row, version) for row in seg_rows]
        levels = _merkle_levels(leaves)

        proved_segments.append(
            {
                "segment_id": sid,
                "seq": seq,
                "tenant_id": tenant_id,
                "prev_segment_hash": seg["prev_segment_hash"],
                "merkle_root": levels[-1][0],
                "n_obs": len(seg_rows),
                "leaf_version": version,
                "segment_hash": seg["segment_hash"],
            }
        )

        for idx in selected_indices:
            row = seg_rows[idx]
            cur_idx = idx
            path_refs: list[list[str]] = []
            for lvl in range(len(levels) - 1):
                cur_level = list(levels[lvl])
                if len(cur_level) % 2:
                    cur_level.append(cur_level[-1])
                sib_idx = cur_idx ^ 1
                side = "L" if sib_idx < cur_idx else "R"
                node_key = f"{sid}:{lvl}:{sib_idx}"
                shared_nodes[node_key] = cur_level[sib_idx]
                path_refs.append([node_key, side])
                cur_idx //= 2

            rec: dict[str, Any] = {
                "obs_id": row["obs_id"],
                "segment_id": sid,
                "leaf_version": version,
                "leaf": leaves[idx],
                "path": path_refs,
            }
            if version >= 2:
                rec["envelope"] = {k: row.get(k) for k in ENVELOPE_FIELDS}
            if "payload" in row:
                rec["payload"] = row["payload"]
            proved_records.append(rec)

    target_seq = int(checkpoint["seq"]) if checkpoint else max_selected_seq
    chain_segments = [
        {
            "segment_id": str(seg["segment_id"]),
            "seq": int(seg["seq"]),
            "tenant_id": str(seg["tenant_id"]),
            "prev_segment_hash": str(seg["prev_segment_hash"]),
            "merkle_root": str(seg["merkle_root"]),
            "n_obs": int(seg["n_obs"]),
            "leaf_version": int(seg.get("leaf_version") or 1),
            "segment_hash": str(seg["segment_hash"]),
        }
        for seg in ordered_segs
        if int(seg["seq"]) <= target_seq
    ]

    return {
        "format": MULTIPROOF_FORMAT,
        "tenant_id": tenant_id,
        "segments": proved_segments,
        "chain": chain_segments,
        "shared_nodes": shared_nodes,
        "records": proved_records,
    }


def verify_multiproof(
    proof: dict[str, Any],
    checkpoint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify a multi-record proof and optionally anchor its segment chain to a checkpoint."""
    if not isinstance(proof, dict) or proof.get("format") != MULTIPROOF_FORMAT:
        return {
            "ok": False,
            "integrity_ok": False,
            "anchored_ok": False,
            "anchored": bool(checkpoint),
            "errors": [f"not a PANOPTIS multiproof ({MULTIPROOF_FORMAT})"],
        }

    errors: list[str] = []
    tenant = proof.get("tenant_id")
    segments = proof.get("segments") or []
    chain = proof.get("chain") or []
    shared_nodes = proof.get("shared_nodes") or {}
    records = proof.get("records") or []

    if not isinstance(records, list) or not records:
        return {
            "ok": False,
            "integrity_ok": False,
            "anchored_ok": False,
            "anchored": bool(checkpoint),
            "errors": ["multiproof must contain at least one record"],
        }
    if len(records) > MAX_MULTIPROOF_RECORDS:
        return {
            "ok": False,
            "integrity_ok": False,
            "anchored_ok": False,
            "anchored": bool(checkpoint),
            "errors": [f"record count exceeds limit ({MAX_MULTIPROOF_RECORDS})"],
        }
    if not isinstance(shared_nodes, dict) or len(shared_nodes) > MAX_MULTIPROOF_PROOF_NODES:
        return {
            "ok": False,
            "integrity_ok": False,
            "anchored_ok": False,
            "anchored": bool(checkpoint),
            "errors": [f"proof node count exceeds limit ({MAX_MULTIPROOF_PROOF_NODES})"],
        }

    seg_by_id: dict[str, dict[str, Any]] = {}
    for seg in segments:
        sid = str(seg.get("segment_id"))
        version = seg.get("leaf_version")
        if version not in (1, 2):
            errors.append(f"segment {sid}: unsupported leaf_version {version}")
            continue
        if seg.get("tenant_id") != tenant:
            errors.append(f"segment {sid}: tenant mismatch")
        expect_seg = segment_hash(
            str(tenant),
            int(seg.get("seq") or 0),
            str(seg.get("merkle_root")),
            str(seg.get("prev_segment_hash")),
            int(seg.get("n_obs") or 0),
            int(version),
        )
        if expect_seg != seg.get("segment_hash"):
            errors.append(f"segment {sid}: segment hash mismatch")
        seg_by_id[sid] = seg

    seen_obs: set[str] = set()
    for rec in records:
        oid = str(rec.get("obs_id", ""))
        if not oid or oid in seen_obs:
            errors.append(f"duplicate or missing obs_id: {oid}")
            continue
        seen_obs.add(oid)

        sid = str(rec.get("segment_id", ""))
        seg = seg_by_id.get(sid)
        if not seg:
            errors.append(f"observation {oid}: unknown segment {sid}")
            continue

        version = rec.get("leaf_version")
        if version not in (1, 2) or version != seg.get("leaf_version"):
            errors.append(f"observation {oid}: invalid leaf_version {version}")
            continue

        leaf_val = rec.get("leaf")
        if not isinstance(leaf_val, str) or not leaf_val:
            errors.append(f"observation {oid}: missing leaf")
            continue

        if "payload" in rec:
            body = rec.get("payload")
            env_sha = (rec.get("envelope") or {}).get("payload_sha256")
            if not isinstance(body, str) or (env_sha and _h(body) != env_sha):
                errors.append(f"observation {oid}: payload hash mismatch")

        if version == 2:
            env = rec.get("envelope")
            if not isinstance(env, dict) or env.get("obs_id") != oid or env.get("tenant_id") != tenant:
                errors.append(f"observation {oid}: invalid envelope")
            elif leaf(env, 2) != leaf_val:
                errors.append(f"observation {oid}: envelope does not hash to leaf")

        acc = leaf_val
        path = rec.get("path") or []
        if len(path) > MAX_MULTIPROOF_PROOF_NODES:
            errors.append(f"observation {oid}: path exceeds node limit")
            continue
        for step in path:
            if not isinstance(step, (list, tuple)) or len(step) != 2:
                errors.append(f"observation {oid}: malformed path entry")
                break
            node_key, side = step
            if side not in ("L", "R"):
                errors.append(f"observation {oid}: invalid sibling direction {side!r}")
                break
            sibling = shared_nodes.get(node_key)
            if not isinstance(sibling, str):
                errors.append(f"observation {oid}: missing shared node {node_key}")
                break
            acc = _h(f"node|{sibling}|{acc}") if side == "L" else _h(f"node|{acc}|{sibling}")
        else:
            if acc != seg.get("merkle_root"):
                errors.append(f"observation {oid}: inclusion path does not reach segment merkle_root")

    integrity_ok = not errors
    anchored_ok = False
    if checkpoint:
        anchor_errors: list[str] = []
        if not chain:
            anchor_errors.append("missing segment chain for checkpoint anchoring")
        else:
            prev = GENESIS
            chain_by_seq: dict[int, dict[str, Any]] = {}
            for idx, cseg in enumerate(chain, 1):
                cseq = cseg.get("seq")
                cver = cseg.get("leaf_version")
                if cseq != idx:
                    anchor_errors.append(f"chain gap at seq {idx} (got {cseq})")
                if cseg.get("tenant_id") != tenant:
                    anchor_errors.append(f"chain seq {cseq}: tenant mismatch")
                if cseg.get("prev_segment_hash") != prev:
                    anchor_errors.append(f"chain seq {cseq}: prev_segment_hash mismatch")
                if cver not in (1, 2):
                    anchor_errors.append(f"chain seq {cseq}: invalid leaf_version")
                else:
                    expect_c = segment_hash(
                        str(tenant),
                        int(cseq or 0),
                        str(cseg.get("merkle_root")),
                        str(prev),
                        int(cseg.get("n_obs") or 0),
                        int(cver),
                    )
                    if expect_c != cseg.get("segment_hash"):
                        anchor_errors.append(f"chain seq {cseq}: segment hash mismatch")
                prev = str(cseg.get("segment_hash"))
                if isinstance(cseq, int):
                    chain_by_seq[cseq] = cseg

            for sid, seg in seg_by_id.items():
                cseg = chain_by_seq.get(int(seg["seq"]))
                if not cseg or cseg.get("segment_hash") != seg.get("segment_hash"):
                    anchor_errors.append(f"segment {sid} is not anchored in the verified chain")

            cp_seq = int(checkpoint["seq"])
            cp_hash = checkpoint.get("segment_hash")
            cp_seg = chain_by_seq.get(cp_seq)
            if not cp_seg or cp_seg.get("segment_hash") != cp_hash:
                anchor_errors.append(
                    f"checkpoint {cp_seq}:{cp_hash} does not match verified chain"
                )
        anchored_ok = not anchor_errors
        errors.extend(anchor_errors)

    return {
        "ok": integrity_ok and (anchored_ok if checkpoint else True),
        "integrity_ok": integrity_ok,
        "anchored_ok": anchored_ok,
        "anchored": bool(checkpoint),
        "tenant_id": tenant,
        "records_verified": len(seen_obs) if integrity_ok else 0,
        "errors": errors,
    }


def _head(arg: str | None) -> dict[str, Any] | None:
    if not arg:
        return None
    seq, _, digest = arg.partition(":")
    return {"seq": int(seq), "segment_hash": digest}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify exported PANOPTIS evidence")
    ap.add_argument("bundle", nargs="?", help="bundle JSON file")
    ap.add_argument("--expect-head", help="SEQ:SEGMENT_HASH of a head known from elsewhere")
    ap.add_argument("--proof", help="verify one record's inclusion proof file instead")
    ap.add_argument("--multiproof", help="verify a multi-record proof file instead")
    ap.add_argument("--checkpoint", help="SEQ:SEGMENT_HASH trusted checkpoint for --multiproof")
    ns = ap.parse_args(argv)
    try:
        if ns.multiproof:
            with open(ns.multiproof, encoding="utf-8") as f:
                raw = f.read(MAX_MULTIPROOF_BYTES + 1)
            if len(raw.encode("utf-8")) > MAX_MULTIPROOF_BYTES:
                raise ValueError(f"multiproof exceeds MAX_MULTIPROOF_BYTES ({MAX_MULTIPROOF_BYTES})")
            report = verify_multiproof(json.loads(raw), _head(ns.checkpoint))
        elif ns.proof:
            with open(ns.proof, encoding="utf-8") as f:
                report = verify_proof(json.load(f))
        elif ns.bundle:
            with open(ns.bundle, encoding="utf-8") as f:
                report = verify_bundle(json.load(f), _head(ns.expect_head))
        else:
            ap.error("give a bundle file or --proof")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        report = {"ok": False, "errors": [f"unreadable input: {exc}"]}
    print(json.dumps(report, indent=2))
    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
