"""Unit tests for bounded repeated-event run comparison and incomplete-result semantics."""

from __future__ import annotations

import time
import unittest
from unittest.mock import patch

from panoptis.compare.runs import _bounded_align, compare


def _event(idx: int, status: str = "OK", op: str = "call", obj: str = "same") -> dict:
    return {
        "event_id": f"ev-{idx}",
        "kind": "TOOL_INVOCATION",
        "operation": op,
        "object": obj,
        "actor": "agent",
        "status": status,
        "time": {"start": f"2026-12-16T00:00:{idx:02d}Z", "duration_ms": 1.0},
        "resources": {"latency_ms": 1.0},
        "inputs": [],
        "outputs": [],
        "missing": [],
    }


class TestBoundedRunComparison(unittest.TestCase):
    def test_repeated_4000_events_differing_at_tail_completes_fast(self) -> None:
        sa = ["TOOL_INVOCATION|call|same"] * 4000
        ka = ["TOOL_INVOCATION|call|same|OK"] * 4000
        kb = ka[:-1] + ["TOOL_INVOCATION|call|same|ERROR"]

        start = time.perf_counter()
        res = _bounded_align(sa, sa, ka, kb, max_cells=250_000)
        elapsed = time.perf_counter() - start

        self.assertFalse(res["incomplete"])
        self.assertEqual(res["work_units"], 1)
        self.assertLess(elapsed, 0.25)

    def test_exceeding_budget_returns_explicit_incomplete_status(self) -> None:
        sa = [f"TOOL_INVOCATION|op_{i}|x" for i in range(50)]
        sb = [f"TOOL_INVOCATION|other_{i}|y" for i in range(50)]
        ka = [f"{s}|OK" for s in sa]
        kb = [f"{s}|OK" for s in sb]

        res = _bounded_align(sa, sb, ka, kb, max_cells=100)
        self.assertTrue(res["incomplete"])
        self.assertEqual(res["reason"], "alignment_budget_exceeded")
        self.assertEqual(res["work_units"], 2500)
        self.assertEqual(res["budget"], 100)

    def test_compare_exposes_incomplete_status_without_claiming_identical(self) -> None:
        events_a = [_event(i, op=f"a_{i}") for i in range(25)]
        events_b = [_event(i, op=f"b_{i}") for i in range(25)]
        summary_a = {
            "run": {"run_id": "run-a", "fingerprint": "fa", "system_version": "1"},
            "events": events_a,
            "graph": {},
            "retries": 0,
            "information": {"artifacts": 0, "content_derivations": 0, "memory_transfers": 0},
            "motifs": {},
        }
        summary_b = {
            "run": {"run_id": "run-b", "fingerprint": "fb", "system_version": "1"},
            "events": events_b,
            "graph": {},
            "retries": 0,
            "information": {"artifacts": 0, "content_derivations": 0, "memory_transfers": 0},
            "motifs": {},
        }

        class FakeWorkspace:
            def graph(self, *_args, **_kwargs):
                class G:
                    relations = {}
                    def descendants(self, *_args, **_kwargs):
                        return set()
                return G()

        with (
            patch("panoptis.compare.runs.summarize", side_effect=[summary_a, summary_b]),
            patch("panoptis.compare.runs._edge_diff", return_value=[]),
            patch("panoptis.compare.runs._resources", return_value={}),
        ):
            out = compare(FakeWorkspace(), "run-a", "run-b", max_alignment_cells=100)  # type: ignore[arg-type]

        self.assertFalse(out["identical_structure"])
        self.assertTrue(out["comparison_status"]["incomplete"])
        self.assertFalse(out["comparison_status"]["complete"])
        self.assertEqual(out["comparison_status"]["reason"], "alignment_budget_exceeded")


if __name__ == "__main__":
    unittest.main()
