---
name: artifact-telemetry-assurance
description: "Assess one service from a named local telemetry snapshot or an explicitly approved health URL. Also covers artifact provenance and endpoint sensor coverage from supplied records."
---

# Artifact and telemetry assurance

Read `imported/AGENTS.md`. Use named, supplied artifacts and endpoint telemetry for offline assurance.

1. Record each digest, signature status, build ID, platform, channel, and vendor advisory reference. Establish artifact identity before comparing releases.
2. Compare package manifests, build metadata, signed provenance, and defensive hardening attributes. Where connected and approved, use the REA MCP tool `inspect_binary_hardening` for a named local executable. Read its current schema and keep unknown indicators distinct from failures.
3. For remediation review, use vendor release metadata to connect the installed version or build to the correction. Report uncertainties such as backports or inconsistent package identifiers. Use ordinary owner-provided regression results for control behavior.
4. Check pre-collected endpoint logs for expected sensor records, event continuity, clock alignment, and expected forwarding. Record where source, collector, or content evidence ends. Map confirmed telemetry gaps to the applicable published taxonomy edition.
5. Return artifact identifiers, observed hardening and provenance, telemetry coverage, and the remediation or evidence gap.

Use static metadata and supplied logs for this workflow. Confirm sensor health through ordinary authorized records, such as heartbeat or configuration-change events.

## Check one service

Run the bundled Python 3.10+ helper from Iona's OpenBot workspace. Bind the snapshot to one approved local file and exact service label. Pass the file as one argument. Form the next argument by appending the exact label to `--service=`, even when the label starts with a hyphen or contains spaces. The `snapshot --help` output defines the schema, freshness limit, and thresholds. The collector should publish a fresh sample atomically to the selected file.

```text
python -I -B imported/server_health.py snapshot "PATH" "--service=LABEL"
```

For a separate, explicitly approved manual check, run the following command against the exact health URL designated by the owner. It sends one HEAD request with a timeout, HTTPS certificate verification, and no credentials, redirect following, or response body. Omit query parameters and fragments from the approved URL.

```text
python -I -B imported/server_health.py endpoint URL
```

Read the JSON `status` and `reason`. `healthy` (`0`) means the evaluated checks passed. `alert` (`1`) means a threshold was breached or the health endpoint returned a non-2xx response. `unknown` (`2`) means the check lacks sufficient trustworthy data. Treat `service_mismatch` as a telemetry gap for the configured source. A stale, invalid, missing, or unreadable snapshot is also a telemetry gap. A failed manual request leaves endpoint health unknown.

For fresh, valid snapshots, `observed_at` is the sample's UTC time and `checked` lists the fields the helper evaluated. Use `alerts` to identify breached fields. A healthy snapshot can omit one counter. Use `checked` to decide which fields have evidence of passing.

## Configure the imported routine

`Monitor one local service snapshot` imports paused with a 3-minute interval. Before enabling it, the owner sets the service label and a single absolute local snapshot path in the routine instruction and confirms that the operator receives messages in Iona's OpenBot chat. Use a regular file dedicated to the approved service and writable only by its producer. Reject network paths or drives and links or reparse points in the path or its ancestors. Keep the HEAD test manual and separately scoped.

Have the approved producer refresh the file atomically at least every 3 minutes, using the actual UTC `observed_at`. Align the read schedule so it normally sees fresh observations. Both HTTP 5xx and login failure counts cover the 300 seconds ending at `observed_at`. Late or skipped runs, delayed producer writes, and repeated samples can leave uncovered time when observed samples for a counter are more than 300 seconds apart. Report known coverage gaps separately from threshold alerts. A later healthy result covers only its own window. Evaluate each window separately and never sum overlapping counts, which can include the same events.

### Persist and compare observations

On the first configured run, use `openbot.list_tables` to check for `iona_snapshot_state`. Use the existing table if it matches this schema. If absent, provision it with `openbot.execute_data`.

```sql
CREATE TABLE IF NOT EXISTS iona_snapshot_state (
    source_key TEXT NOT NULL PRIMARY KEY,
    state_json TEXT NOT NULL
)
```

Compute `source_key` as the SHA-256 hex of `[LABEL, PATH]` serialized as compact JSON with ASCII escaping and encoded as UTF-8. Use the exact configured label and pinned path. Read the row with `openbot.query_data` using a `?` parameter. Keep `last_observed_at`, `open_alerts` keyed by metric with first and latest breach times, and a separate `gap` with its reason, outstanding checks, and observation baseline. Store only sanitized metadata. Persist changes with `openbot.execute_data` and bound parameters before reporting. Insert only if the row is absent. Update only where `source_key` and the previously read `state_json` match. On a conflict, read again and recompute. Initialize a missing row without inferring recoveries. Treat unreadable or unsaved state as a gap.

1. Compare `observed_at` as a UTC instant, preserving all fractional digits (up to nine). When fractions have different lengths, pad the shorter fraction on the right with zeros before comparing. A fresh, valid incomplete result can advance `last_observed_at` when the helper returns it. Equal and older observations leave threshold alerts and gap closures unchanged. `unknown` leaves every threshold alert open.
2. Record each metric in `alerts` on a newer valid observation. Resolve a metric only when a newer `healthy` or `alert` result covers it in `checked` and leaves it out of `alerts`, with a time later than its last breach. A later healthy result that checks `login_failure_count` but omits an open `http_5xx_count` leaves the HTTP alarm open.
3. Keep telemetry gaps independently. Record unusable output, an `unknown` result, or a fresh result missing an open alarm's metric. On incomplete data, record missing `service_state`, missing `disk_free_percent`, or the absence of both counters when applicable. Retain the gap's outstanding checks until a newer usable result covers them. Either counter can satisfy a gap caused by both being absent. A specific missing alarm metric requires that exact field. When the gap has no specific missing checks, a newer usable result restores visibility. Report restored visibility even if some thresholds still breach.
4. Report new or changed alerts and gaps, metric-specific recoveries, and restored visibility. Retain pending notices with state until verified in Iona's chat. Suppress verified duplicates and uneventful runs. Share only the configured label, UTC timestamps, status, reason code, and affected metric names. Keep paths, raw values, sample labels, and command output out of chat.
