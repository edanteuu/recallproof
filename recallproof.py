#!/usr/bin/env python3
"""RecallProof — permanent correction & revocation chains for AI artifacts.

Problem: permanent storage (Arweave) makes AI artifacts tamper-evident, but
it cannot *unpublish* a poisoned dataset, a withdrawn-consent corpus, or a
wrong model output. Downstream users keep trusting the first copy they find.

RecallProof adds the missing layer: an append-only, hash-chained manifest
graph where every artifact version carries a status (active / corrected /
revoked), a reason code, and a pointer to the manifest it supersedes. The
manifests themselves are small canonical-JSON documents designed to live
permanently on Arweave (ANS-104 tags, Turbo free-tier size guard), while
batch audits over the artifact set are packaged as a bounded Nosana job
(Simple strategy, 1 replica, hard timeout) so decentralized GPU credits
cannot be burned by an infinite deployment.

Stdlib only. No network, no wallet, no funds required to build or verify.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone

SCHEMA = "recallproof/manifest@1"
STATUSES = ("active", "corrected", "revoked")
REASON_CODES = (
    "initial-release",
    "data-error",
    "consent-withdrawn",
    "poisoning-suspected",
    "license-change",
    "model-defect",
    "superseded-by-better-version",
)
# Turbo subsidised free-upload ceiling per data item (bytes), read from
# ar.io docs 2026-12-24. Manifests must stay under it to remain $0.
TURBO_FREE_LIMIT_BYTES = 107_520


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def merkle_root(leaf_hexes: list[str]) -> str:
    """Binary Merkle root over hex leaf hashes; odd leaf is promoted."""
    if not leaf_hexes:
        return sha256_hex(b"")
    level = [bytes.fromhex(x) for x in leaf_hexes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(hashlib.sha256(level[i] + level[i + 1]).digest())
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def build_manifest(*, project: str, version: str, status: str, reason: str,
                   artifacts: dict[str, str], supersedes: str | None = None,
                   note: str = "", created_at: str | None = None) -> dict:
    if status not in STATUSES:
        raise ValueError(f"status must be one of {STATUSES}")
    if reason not in REASON_CODES:
        raise ValueError(f"reason must be one of {REASON_CODES}")
    if status == "active" and supersedes is None and reason != "initial-release":
        raise ValueError("first active manifest must use reason=initial-release")
    if status in ("corrected", "revoked") and not supersedes:
        raise ValueError(f"{status} manifest must name the manifest it supersedes")
    items = [{"role": role, "sha256": artifacts[role]} for role in sorted(artifacts)]
    body = {
        "schema": SCHEMA,
        "project": project,
        "version": version,
        "status": status,
        "reason": reason,
        "note": note,
        "created_at": created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "supersedes": supersedes,
        "artifacts": items,
        "artifact_merkle_root": merkle_root([i["sha256"] for i in items]),
    }
    body["manifest_id"] = sha256_hex(canonical(body))
    return body


def verify_manifest(manifest: dict, files: dict[str, str] | None = None) -> list[str]:
    """Return a list of problems; empty means valid."""
    problems = []
    if manifest.get("schema") != SCHEMA:
        problems.append("unknown schema")
    claimed = manifest.get("manifest_id")
    body = {k: v for k, v in manifest.items() if k != "manifest_id"}
    if claimed != sha256_hex(canonical(body)):
        problems.append("manifest_id does not match canonical body hash (tampered or re-serialised)")
    items = manifest.get("artifacts", [])
    if manifest.get("artifact_merkle_root") != merkle_root([i.get("sha256", "") for i in items]):
        problems.append("artifact Merkle root mismatch")
    if files:
        by_role = {i["role"]: i["sha256"] for i in items}
        for role, path in files.items():
            if role not in by_role:
                problems.append(f"file supplied for unknown role {role}")
            elif not os.path.exists(path):
                problems.append(f"missing file for role {role}: {path}")
            elif hash_file(path) != by_role[role]:
                problems.append(f"artifact {role} hash mismatch — file changed since manifest")
    return problems


def resolve_chain(manifests: list[dict]) -> dict:
    """Resolve a set of manifests into current status per project.

    A manifest is superseded when another manifest names it in `supersedes`.
    The head (never superseded) decides current status; history is kept so
    a revoked version remains provably revoked, not silently deleted.
    Forks (two heads) are reported, never silently merged.
    """
    by_id = {m["manifest_id"]: m for m in manifests}
    superseded = {m["supersedes"] for m in manifests if m.get("supersedes")}
    heads = [m for m in manifests if m["manifest_id"] not in superseded]
    broken = [m["manifest_id"] for m in manifests
              if m.get("supersedes") and m["supersedes"] not in by_id]
    result = {"heads": [h["manifest_id"] for h in heads],
              "broken_links": broken, "fork": len(heads) > 1}
    if len(heads) == 1:
        head = heads[0]
        result.update(current_status=head["status"], current_version=head["version"],
                      reason=head["reason"], usable=head["status"] == "active")
        # walk history head -> root
        chain, seen, cur = [], set(), head
        while cur and cur["manifest_id"] not in seen:
            chain.append(cur["version"] + ":" + cur["status"])
            seen.add(cur["manifest_id"])
            cur = by_id.get(cur.get("supersedes") or "")
        result["history"] = list(reversed(chain))
    return result


def arweave_payload(manifest: dict) -> dict:
    """ANS-104 tag set + payload for permanent storage. Refuses oversize."""
    payload = canonical(manifest)
    if len(payload) > TURBO_FREE_LIMIT_BYTES:
        raise ValueError(f"manifest is {len(payload)} bytes > Turbo free limit "
                         f"{TURBO_FREE_LIMIT_BYTES}; split artifacts, keep manifest small")
    return {
        "content_type": "application/json",
        "bytes": len(payload),
        "free_tier_eligible": True,
        "tags": [
            {"name": "App-Name", "value": "RecallProof"},
            {"name": "App-Version", "value": "1"},
            {"name": "Content-Type", "value": "application/json"},
            {"name": "RecallProof-Project", "value": manifest["project"]},
            {"name": "RecallProof-Version", "value": manifest["version"]},
            {"name": "RecallProof-Status", "value": manifest["status"]},
            {"name": "RecallProof-Reason", "value": manifest["reason"]},
            {"name": "RecallProof-Manifest-Id", "value": manifest["manifest_id"]},
            {"name": "RecallProof-Supersedes", "value": manifest.get("supersedes") or "none"},
        ],
        "payload_sha256": sha256_hex(payload),
    }


def nosana_job(manifest: dict, *, image: str = "python:3.12-slim",
               timeout_minutes: int = 30) -> dict:
    """Bounded Nosana deployment spec for a batch audit of this manifest.

    Guardrails are the point: Simple strategy (not Infinite), 1 replica,
    hard container timeout — the three settings HackerNoon's own guide
    warns will otherwise drain the $70 participant credits.
    """
    if timeout_minutes <= 0 or timeout_minutes > 360:
        raise ValueError("timeout must be 1..360 minutes")
    return {
        "deployment_strategy": "Simple",
        "replica_count": 1,
        "container_timeout_minutes": timeout_minutes,
        "image": image,
        "command": ["python", "recallproof.py", "audit",
                    "--manifest-id", manifest["manifest_id"]],
        "env": {"RECALLPROOF_PROJECT": manifest["project"],
                "RECALLPROOF_MERKLE_ROOT": manifest["artifact_merkle_root"]},
        "credit_guardrails": {
            "strategy_must_not_be": "Infinite",
            "stop_when_idle": True,
            "note": "At $0.48/h (RTX 5090 market in the hackathon guide) a "
                    "30-minute audit costs ~$0.24 of the $70 participant credits.",
        },
    }


# --- batch audit workload (what runs on Nosana at scale) -------------------
TOKEN = re.compile(r"[a-z0-9]+")


def audit_records(records: list[str]) -> dict:
    """Deterministic near-duplicate / poisoning-signal audit over text records.

    Flags exact duplicates and records whose token distribution is a extreme
    outlier vs the corpus (a cheap first-pass poisoning smell test). Pure
    stdlib so the same code runs on a laptop and in the Nosana container.
    """
    tokenised = [TOKEN.findall(r.lower()) for r in records]
    hashes = [sha256_hex(r.encode()) for r in records]
    dupes = [h for h, c in Counter(hashes).items() if c > 1]
    corpus = Counter(t for toks in tokenised for t in toks)
    total = sum(corpus.values()) or 1
    outliers = []
    for i, toks in enumerate(tokenised):
        if not toks:
            outliers.append({"index": i, "signal": "empty-record"})
            continue
        # hapax ratio: share of tokens occurring exactly once in the corpus.
        # Stuffed/poisoned records are almost all hapax; genuine records
        # reuse the corpus vocabulary. Works even on small corpora, unlike
        # raw -log frequency which compresses when the corpus is tiny.
        hapax = sum(1 for t in toks if corpus[t] == 1) / len(toks)
        if len(toks) >= 5 and hapax > 0.8:
            outliers.append({"index": i, "signal": "rare-token-stuffing",
                             "hapax_ratio": round(hapax, 3)})
    report = {"records": len(records), "exact_duplicate_hashes": dupes,
              "outliers": outliers, "vocabulary": len(corpus)}
    report["report_sha256"] = sha256_hex(canonical(report))
    return report


# --- CLI --------------------------------------------------------------------
def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="recallproof")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("create")
    c.add_argument("--project", required=True)
    c.add_argument("--version", required=True)
    c.add_argument("--status", default="active", choices=STATUSES)
    c.add_argument("--reason", default="initial-release", choices=REASON_CODES)
    c.add_argument("--supersedes")
    c.add_argument("--note", default="")
    c.add_argument("--artifact", action="append", required=True,
                   help="role=path, repeatable")
    c.add_argument("--out", required=True)

    v = sub.add_parser("verify")
    v.add_argument("manifest")
    v.add_argument("--artifact", action="append", default=[])

    r = sub.add_parser("resolve")
    r.add_argument("manifests", nargs="+")

    a = sub.add_parser("arweave")
    a.add_argument("manifest")

    n = sub.add_parser("nosana-job")
    n.add_argument("manifest")
    n.add_argument("--timeout-minutes", type=int, default=30)

    au = sub.add_parser("audit")
    au.add_argument("--records", help="text file, one record per line")
    au.add_argument("--manifest-id")

    args = p.parse_args(argv)

    if args.cmd == "create":
        artifacts = {}
        for spec in args.artifact:
            role, _, path = spec.partition("=")
            artifacts[role] = hash_file(path)
        m = build_manifest(project=args.project, version=args.version,
                           status=args.status, reason=args.reason,
                           artifacts=artifacts, supersedes=args.supersedes,
                           note=args.note)
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(m, f, indent=2, ensure_ascii=False)
        print(json.dumps({"manifest_id": m["manifest_id"], "out": args.out}, indent=2))
    elif args.cmd == "verify":
        m = _load(args.manifest)
        files = dict(s.split("=", 1) for s in args.artifact)
        problems = verify_manifest(m, files)
        print(json.dumps({"valid": not problems, "problems": problems}, indent=2))
        return 0 if not problems else 1
    elif args.cmd == "resolve":
        print(json.dumps(resolve_chain([_load(x) for x in args.manifests]), indent=2))
    elif args.cmd == "arweave":
        print(json.dumps(arweave_payload(_load(args.manifest)), indent=2))
    elif args.cmd == "nosana-job":
        print(json.dumps(nosana_job(_load(args.manifest),
                                    timeout_minutes=args.timeout_minutes), indent=2))
    elif args.cmd == "audit":
        if args.records:
            with open(args.records, encoding="utf-8") as f:
                records = [line.rstrip("\n") for line in f if line.strip()]
        else:
            records = []
        print(json.dumps(audit_records(records), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
