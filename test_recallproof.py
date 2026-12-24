import copy
import unittest

from recallproof import (arweave_payload, audit_records, build_manifest,
                         merkle_root, nosana_job, resolve_chain, verify_manifest)

H = lambda c: c * 64  # fake sha256 hex


def chain():
    v1 = build_manifest(project="demo", version="1.0.0", status="active",
                        reason="initial-release",
                        artifacts={"dataset": H("a"), "model": H("b")},
                        created_at="2026-12-24T00:00:00Z")
    v2 = build_manifest(project="demo", version="1.0.1", status="corrected",
                        reason="data-error", supersedes=v1["manifest_id"],
                        artifacts={"dataset": H("c"), "model": H("b")},
                        created_at="2026-12-24T01:00:00Z")
    v3 = build_manifest(project="demo", version="1.0.1", status="revoked",
                        reason="consent-withdrawn", supersedes=v2["manifest_id"],
                        artifacts={"dataset": H("c"), "model": H("b")},
                        created_at="2026-12-24T02:00:00Z")
    return v1, v2, v3


class TestRecallProof(unittest.TestCase):
    def test_valid_manifest_verifies(self):
        v1, _, _ = chain()
        self.assertEqual(verify_manifest(v1), [])

    def test_tamper_detected(self):
        v1, _, _ = chain()
        bad = copy.deepcopy(v1)
        bad["status"] = "revoked"
        self.assertTrue(verify_manifest(bad))

    def test_revocation_wins_and_history_kept(self):
        v1, v2, v3 = chain()
        r = resolve_chain([v3, v1, v2])  # order must not matter
        self.assertEqual(r["current_status"], "revoked")
        self.assertFalse(r["usable"])
        self.assertEqual(r["history"],
                         ["1.0.0:active", "1.0.1:corrected", "1.0.1:revoked"])

    def test_fork_reported_not_merged(self):
        v1, v2, _ = chain()
        rival = build_manifest(project="demo", version="9.9.9", status="corrected",
                               reason="model-defect", supersedes=v1["manifest_id"],
                               artifacts={"dataset": H("d")},
                               created_at="2026-12-24T03:00:00Z")
        self.assertTrue(resolve_chain([v1, v2, rival])["fork"])

    def test_corrected_requires_supersedes(self):
        with self.assertRaises(ValueError):
            build_manifest(project="x", version="2", status="corrected",
                           reason="data-error", artifacts={"dataset": H("a")})

    def test_merkle_order_sensitive_and_stable(self):
        self.assertEqual(merkle_root([H("a"), H("b")]), merkle_root([H("a"), H("b")]))
        self.assertNotEqual(merkle_root([H("a"), H("b")]), merkle_root([H("b"), H("a")]))

    def test_arweave_payload_free_tier_and_tags(self):
        _, _, v3 = chain()
        p = arweave_payload(v3)
        self.assertTrue(p["free_tier_eligible"])
        tags = {t["name"]: t["value"] for t in p["tags"]}
        self.assertEqual(tags["RecallProof-Status"], "revoked")
        self.assertEqual(tags["RecallProof-Supersedes"], v3["supersedes"])

    def test_nosana_job_guardrails(self):
        v1, _, _ = chain()
        job = nosana_job(v1, timeout_minutes=30)
        self.assertEqual(job["deployment_strategy"], "Simple")
        self.assertEqual(job["replica_count"], 1)
        with self.assertRaises(ValueError):
            nosana_job(v1, timeout_minutes=9999)

    def test_audit_flags_duplicates_and_stuffing(self):
        records = ["invoice total paid by bank transfer"] * 2 + \
                  ["zxqw vbnm kjhg poiuy trewq asdfg zxcvb qwert yuiop"]
        report = audit_records(records)
        self.assertEqual(len(report["exact_duplicate_hashes"]), 1)
        self.assertTrue(any(o["signal"] == "rare-token-stuffing"
                            for o in report["outliers"]))


if __name__ == "__main__":
    unittest.main()
