"""Unit tests for checkpoint-anchored multi-record evidence proofs and offline verifier."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from panoptis.evidence.verifier import (
    ENVELOPE_FIELDS,
    GENESIS,
    MAX_MULTIPROOF_RECORDS,
    _h,
    build_multiproof,
    leaf,
    main,
    merkle_root,
    segment_hash,
    verify_multiproof,
)


def _make_obs(obs_id: str, seg_id: str, payload: str, tenant: str = "tenant-1") -> dict:
    obs = {field: f"{field}-{obs_id}" for field in ENVELOPE_FIELDS}
    obs["obs_id"] = obs_id
    obs["tenant_id"] = tenant
    obs["segment_id"] = seg_id
    obs["payload"] = payload
    obs["payload_sha256"] = _h(payload)
    return obs


def _make_fixture() -> tuple[list[dict], list[dict], dict]:
    tenant = "tenant-1"
    obs_seg1 = [
        _make_obs("obs-01", "seg-1", "payload-1", tenant),
        _make_obs("obs-02", "seg-1", "payload-2", tenant),
        _make_obs("obs-03", "seg-1", "payload-3", tenant),
        _make_obs("obs-04", "seg-1", "payload-4", tenant),
    ]
    root1 = merkle_root([leaf(o, 2) for o in obs_seg1])
    hash1 = segment_hash(tenant, 1, root1, GENESIS, len(obs_seg1), 2)
    seg1 = {
        "segment_id": "seg-1",
        "seq": 1,
        "tenant_id": tenant,
        "prev_segment_hash": GENESIS,
        "merkle_root": root1,
        "n_obs": len(obs_seg1),
        "leaf_version": 2,
        "segment_hash": hash1,
    }

    obs_seg2 = [
        _make_obs("obs-05", "seg-2", "payload-5", tenant),
        _make_obs("obs-06", "seg-2", "payload-6", tenant),
    ]
    root2 = merkle_root([leaf(o, 2) for o in obs_seg2])
    hash2 = segment_hash(tenant, 2, root2, hash1, len(obs_seg2), 2)
    seg2 = {
        "segment_id": "seg-2",
        "seq": 2,
        "tenant_id": tenant,
        "prev_segment_hash": hash1,
        "merkle_root": root2,
        "n_obs": len(obs_seg2),
        "leaf_version": 2,
        "segment_hash": hash2,
    }

    checkpoint = {"seq": 2, "segment_hash": hash2}
    return [seg1, seg2], obs_seg1 + obs_seg2, checkpoint


class TestMultiproofVerifier(unittest.TestCase):
    def test_valid_anchored_multiproof_across_segments(self) -> None:
        segs, obs, checkpoint = _make_fixture()
        proof = build_multiproof("tenant-1", segs, obs, ["obs-01", "obs-02", "obs-06"], checkpoint)
        res = verify_multiproof(proof, checkpoint)

        self.assertTrue(res["ok"])
        self.assertTrue(res["integrity_ok"])
        self.assertTrue(res["anchored_ok"])
        self.assertTrue(res["anchored"])
        self.assertEqual(res["records_verified"], 3)

    def test_unanchored_integrity_reported_separately_from_wrong_checkpoint(self) -> None:
        segs, obs, checkpoint = _make_fixture()
        proof = build_multiproof("tenant-1", segs, obs, ["obs-01", "obs-06"], checkpoint)

        unanchored = verify_multiproof(proof, None)
        self.assertTrue(unanchored["ok"])
        self.assertTrue(unanchored["integrity_ok"])
        self.assertFalse(unanchored["anchored"])
        self.assertFalse(unanchored["anchored_ok"])

        wrong_cp = verify_multiproof(proof, {"seq": 2, "segment_hash": "f" * 64})
        self.assertFalse(wrong_cp["ok"])
        self.assertTrue(wrong_cp["integrity_ok"])
        self.assertFalse(wrong_cp["anchored_ok"])

    def test_rejects_tampered_payload_sibling_and_invalid_direction(self) -> None:
        segs, obs, checkpoint = _make_fixture()
        proof = build_multiproof("tenant-1", segs, obs, ["obs-01", "obs-06"], checkpoint)

        bad_payload = copy.deepcopy(proof)
        bad_payload["records"][0]["payload"] = "tampered"
        self.assertFalse(verify_multiproof(bad_payload, checkpoint)["integrity_ok"])

        bad_sibling = copy.deepcopy(proof)
        first_node_key = next(iter(bad_sibling["shared_nodes"]))
        bad_sibling["shared_nodes"][first_node_key] = "0" * 64
        self.assertFalse(verify_multiproof(bad_sibling, checkpoint)["integrity_ok"])

        bad_dir = copy.deepcopy(proof)
        bad_dir["records"][0]["path"][0][1] = "X"
        self.assertFalse(verify_multiproof(bad_dir, checkpoint)["integrity_ok"])

    def test_rejects_duplicates_unknown_version_missing_leaf_and_chain_gap(self) -> None:
        segs, obs, checkpoint = _make_fixture()
        proof = build_multiproof("tenant-1", segs, obs, ["obs-01", "obs-06"], checkpoint)

        dup = copy.deepcopy(proof)
        dup["records"].append(copy.deepcopy(dup["records"][0]))
        self.assertFalse(verify_multiproof(dup, checkpoint)["integrity_ok"])

        unknown_ver = copy.deepcopy(proof)
        unknown_ver["records"][0]["leaf_version"] = 99
        self.assertFalse(verify_multiproof(unknown_ver, checkpoint)["integrity_ok"])

        missing_leaf = copy.deepcopy(proof)
        missing_leaf["records"][0].pop("leaf")
        self.assertFalse(verify_multiproof(missing_leaf, checkpoint)["integrity_ok"])

        gapped = copy.deepcopy(proof)
        gapped["chain"][1]["seq"] = 3
        res_gap = verify_multiproof(gapped, checkpoint)
        self.assertTrue(res_gap["integrity_ok"])
        self.assertFalse(res_gap["anchored_ok"])

    def test_bounds_record_count_and_cli_integration(self) -> None:
        segs, obs, checkpoint = _make_fixture()
        proof = build_multiproof("tenant-1", segs, obs, ["obs-01", "obs-06"], checkpoint)

        too_many = copy.deepcopy(proof)
        too_many["records"] = too_many["records"] * (MAX_MULTIPROOF_RECORDS // 2 + 2)
        self.assertFalse(verify_multiproof(too_many, checkpoint)["ok"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "multiproof.json"
            p.write_text(json.dumps(proof), encoding="utf-8")
            cp_arg = f"{checkpoint['seq']}:{checkpoint['segment_hash']}"
            self.assertEqual(main(["--multiproof", str(p), "--checkpoint", cp_arg]), 0)
            self.assertEqual(main(["--multiproof", str(p), "--checkpoint", f"2:{'a' * 64}"]), 1)


if __name__ == "__main__":
    unittest.main()
