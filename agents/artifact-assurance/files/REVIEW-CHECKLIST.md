# Review checklist

## Before review

- [ ] Scope revision, asset IDs, artifact IDs, owner, purpose, and budget are recorded.
- [ ] Record release identifier, platform, digest, signing authority, verification result, and source. Compare metadata and owner-provided release evidence with vendor notes to establish whether a fixed release is present.

## Service health

- [ ] Pin one asset, service label, approved producer and local file, permitted cadence and destination, and the exact URL if HEAD is separately approved.
- [ ] Read the JSON result with UTC check and sample times where available. Record measured threshold breaches, unexpected HTTP status, and check gaps explicitly.
- [ ] Compare against the last verified observation for the same source. Notify once per new or materially changed issue. Preserve open alarms through duplicates, older observations, unknown results, and missing measurements.
- [ ] For each recovering snapshot metric, verify a newer `observed_at`, presence in `checked`, and absence from `alerts`. Record restored visibility and any still-open or newly breached metric separately.

## Before handoff

- [ ] Review existing event samples or benign health-check logs for expected sensor fields and timestamps. Separate rule misses, ingestion gaps, and unsupported fields.
- [ ] Return artifact assurance results and documented telemetry gaps with a likely owner, and send normalized advisory identifiers to Threat Intel.
- [ ] Evidence identifiers, gaps, and the next owner are recorded in the intent result.
