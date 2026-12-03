# Defensive Python toolkit

The commands use Python 3.10 or later and the standard library. Run them from the repository root. See the [OpenBot agent import guide](https://github.com/nightly-labs/openbot/blob/main/docs/architecture/agents.md#agent-import).

| Command | Input and output |
| --- | --- |
| `python -m toolkit.dual_graph DATABASE --help` | Opens a local SQLite ledger for asset inventory, review records, and coverage. |
| `python -m toolkit.guardrails POLICY scope ACTION ASSET` | Checks exact `action:asset` entries in `allow` and `deny` arrays. Deny takes precedence. |
| `python -m toolkit.guardrails POLICY destination URL IP [IP ...]` | Checks an HTTPS URL against host rules and a caller-supplied set of resolved addresses. |
| `python -m toolkit.evidence_verifier ARCHIVE FINDING --format sarif` | Verifies a quote against an HTTP file and writes a minimized report to standard output. Other formats are `json`, `csv`, and `markdown`. |
| `python -m toolkit.code_preaudit SOURCE --blocklist DIGESTS` | Reads a local file or bounded source tree and reports flagged behaviors and SHA-256 digests. The optional blocklist is a JSON array of digests. |
| `python -m toolkit.knowledge_pack CWE-862` | Searches the curated catalog. Pass `--index FILE` to search a rebuilt catalog. |
| `python scripts/build_knowledge_pack.py --inputs SNAPSHOTS --output INDEX` | Builds the metadata index from the six local snapshots listed in the [knowledge guide](../knowledge/README.md). |
| `python -m toolkit.intel_feeds kev CVE-ID` | Checks whether CISA lists a public CVE in its Known Exploited Vulnerabilities catalog. |
| `python -m toolkit.intel_feeds epss CVE-ID` | Retrieves the dated FIRST Exploit Prediction Scoring System probability and percentile. |
| `python -m toolkit.intel_feeds osv ECOSYSTEM PACKAGE VERSION` | Retrieves OSV advisory IDs and CVE aliases for one public package version. |
| `python -m toolkit.vdp_reviewer REPORT POLICY` | Evaluates seven checks for a locally supplied vulnerability disclosure draft. |
| `python -m toolkit.benchmark_harness ORACLE RESULTS` | Scores a fixed corpus of defensive review records and returns per-gate outcomes and a Wilson 95% confidence interval. |

Decision commands return `0` for success and `1` for a failed check or an intake requiring review. Invalid input or an operational error normally returns `2`. The taxonomy builder uses exit `1` for errors.

## Coverage ledger

Use `asset` and `link_assets` to record inventory and lineage. Save each scope revision with `freeze_scope MISSION REVISION REQUIREMENTS`. The requirements file maps asset IDs to nonempty arrays of required check IDs. A scope revision keeps the same definition across retries.

Use `record` for a review goal, intent, fact, hint, or finding. The `pending` command reads outstanding intents, and `search` returns the first 100 literal matches within a mission. Use `anchor MISSION REVISION NODE ASSET CHECK accepted --evidence DIGEST` after the custodian accepts a fact and records the digest of its supporting evidence. The latest status for each required check determines coverage. An asset counts as reviewed after all its required checks have accepted evidence. An empty scope returns a null percentage. Use `check_history` to read status changes for one check.

## Guardrails and archive input

Destination rules support exact hosts and strict subdomains such as `*.example.test`. Denials can also name an IP network. An explicitly allowed IP network can cover a literal destination. The destination check evaluates supplied DNS answers; connection control and DNS binding belong to the calling system. The Python helper `artifact_path` checks an existing relative file against an approved root and rejects link traversal. Run local readers on approved, stable snapshots.

A finding JSON file contains `asset`, `control`, `severity`, `entry` (zero-based), `direction` (`request` or `response`), and a verbatim `quote`. Use a HAR archive or a single exchange with HAR-shaped `request` and `response` objects. For a base64 field containing wire bytes, the verifier handles gzip and zlib or raw deflate, then requires UTF-8. A plain HAR text field is treated as decoded text. Archive reads are capped at 32 MiB and decoded bodies at 4 MiB.

Exports contain a stable finding fingerprint, severity, and evidence state. They omit raw traffic, quotes, source digests, names, and arbitrary free text. Use opaque asset and control identifiers when sharing fingerprints. A matched quote binds an excerpt to supplied content. The disclosure reviewer separately checks approved evidence references. [SARIF 2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)

The intake scanner uses Python syntax trees and shell-pattern heuristics. It reports process invocation, dynamic evaluation, decoding, and possible credential access for operator review. `no-indicators` means the supported checks found no matching pattern. Unsupported files or linked entries require manual review.

## Review rubric

Keep the disclosure policy separate from the draft. It specifies `allowed_classes`, optional `denied_classes`, `supported_versions`, and `accepted_evidence` containing SHA-256 digests. Supply the report's `finding_id`, `classification`, `affected_version`, integer `affected` and `population`, `author`, `verifier`, `reviewer`, `subject_model`, `reviewer_model`, supporting `evidence` digests, and `claims` with `statement` and `evidence` in each entry. The checks use the recorded identities and the operator's evidence register.

Each benchmark oracle record has a unique `case_id`, `component`, `class`, nonempty `keywords` array, and `proof` array of expected evidence digests. Results supply those fields and `status` of `candidate` or `verified`. A duplicate verified result fails its case. Candidates are counted separately from verified results. An empty corpus has no score or interval. Use `--falsify` with a single oracle object and a passing result to verify that removing each required field fails only its gate.

The advisory commands use fixed HTTPS endpoints and accept public identifiers. [CISA KEV](https://github.com/cisagov/kev-data), [FIRST EPSS](https://api.first.org/epss/), [OSV query documentation](https://google.github.io/osv.dev/post-v1-query/)

## Offline tests

```sh
python -B -m unittest toolkit.test_toolkit -v
```
