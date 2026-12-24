# RecallProof

**Permanent storage can prove an AI artifact existed. It cannot tell you to stop using it.**

RecallProof is an append-only correction & revocation chain for AI datasets,
models, prompts, and outputs. Every version gets a small canonical-JSON
manifest — artifact SHA-256 hashes, a Merkle root, a status
(`active` / `corrected` / `revoked`), a reason code, and a pointer to the
manifest it supersedes. Manifests are designed to live permanently on
**Arweave**; batch audits over the artifact set run as bounded jobs on
**Nosana** decentralized GPUs.

Built solo for the HackerNoon **Decentralize AI Hackathon, Round 2**
(Arweave + Nosana tracks). Stdlib-only Python, zero capital to build,
verify, or store a manifest.

## Why

Round 1 Arweave winners sealed model files, froze benchmarks, and anchored
audit receipts. All of that answers *"is this the artifact I think it is?"*
None of it answers the next question every real deployment hits:

> The dataset was poisoned / consent was withdrawn / the model is defective.
> The permanent copy still exists — how does a downstream user, months
> later, discover that this version must no longer be used?

Deleting is impossible on permanent storage, and silent replacement breaks
provenance. RecallProof makes the correction itself permanent: a revoked
version stays provably revoked, with its full history intact.

## How it works

1. **Manifest** — canonical JSON, `manifest_id = SHA-256(body)`, artifact
   hashes committed in a Merkle root. Tampering with any field breaks the id.
2. **Chain** — `corrected`/`revoked` manifests must name `supersedes`.
   Resolving a set of manifests finds the head; forks are reported, never
   silently merged; broken links are surfaced.
3. **Arweave** — `arweave` command emits the ANS-104 tag set
   (`RecallProof-Project/Version/Status/Reason/Manifest-Id/Supersedes`) so
   anyone can query the permanent record by project and status. Payloads
   are size-guarded under Turbo's 107,520-byte free-upload ceiling, so a
   manifest costs $0 to store. Demo manifest: **704 bytes**.
4. **Nosana** — `nosana-job` emits a deployment spec with the credit
   guardrails the hackathon guide warns about: **Simple** strategy (never
   Infinite), 1 replica, hard container timeout. A 30-minute audit at the
   guide's $0.48/h RTX 5090 market price costs ≈ **$0.24** of the $70
   participant credits.
5. **Audit workload** — deterministic duplicate + rare-token-stuffing
   detection (hapax ratio) over dataset records; the report is hashed so
   the audit result itself can be anchored in the next manifest.

## Quickstart

```bash
python3 -m unittest -v            # 9 tests

python3 recallproof.py create --project invoice-extractor --version 1.0.0 \
  --artifact dataset=examples/dataset-v1.txt \
  --artifact model=examples/model-card.txt \
  --out examples/manifest-v1.json

python3 recallproof.py verify examples/manifest-v1.json \
  --artifact dataset=examples/dataset-v1.txt \
  --artifact model=examples/model-card.txt

python3 recallproof.py audit --records examples/dataset-v2.txt
python3 recallproof.py resolve examples/manifest-v1.json \
  examples/manifest-v2.json examples/manifest-v3-revoked.json
python3 recallproof.py arweave examples/manifest-v3-revoked.json
python3 recallproof.py nosana-job examples/manifest-v3-revoked.json
```

Demo resolve output:

```json
{
  "current_status": "revoked",
  "current_version": "1.0.1",
  "reason": "consent-withdrawn",
  "usable": false,
  "history": ["1.0.0:active", "1.0.1:corrected", "1.0.1:revoked"]
}
```

## Roadmap (Round 2 build updates)

- Publish manifests to Arweave via Turbo and query the chain back by tags.
- Run the audit workload on Nosana with the participant credits; publish
  cost-per-audit measurements in a follow-up HackerNoon post.
- Browser verifier: paste a manifest id, see status + history, no install.

## License

MIT
