# Service Health Monitoring and Correction Check

## Owner

Iona owns health observations and notices. Sable assesses website control intent and supplied configuration. Tamsin reviews source and configuration files as static data. Elin independently confirms one finding and its correction.

## Inputs

- Mission and intent IDs, Vesper's approved scope revision and expiry, one named server or service asset, and its exact service label.
- An approved producer, one absolute local snapshot path dedicated to that service, its collection cadence, the monitored metrics, and the named operator and telemetry owner. Record an authorized destination for alerts, telemetry gaps, and recovery.
- For a separate one-off test, the approved credential-free HTTP(S) health URL, observation point, expected 2xx response, and timeout if different from the five-second default.
- For a security finding, the expected control, the supplied baseline and corrected revisions, and any sanitized evidence of effective behavior from the operator.

## Constraints

Keep scheduled work scoped to the pinned snapshot path. Leave the routine inactive until the operator approves its values and cadence and the routine instructions reflect the alert and recovery rules below. Reject network paths and drives, non-regular files, and links or reparse points in the file or its ancestors. Real snapshots come from the approved producer. Use original UTC timestamps and observed counters, with unavailable values left missing or null. Use an isolated local fixture for examples. Keep synthetic inputs out of service status records. Use read-only checks and keep service lifecycle changes and fault injection outside this mission.

## Steps

1. **Run the first snapshot check offline.** Use Python 3.10 or later from Iona's imported workspace. In the example, `health-fixture.json` is a fixture supplied or written for this exercise. Pin its absolute path for the run and substitute that path and the exact fixture service label in the command.

   ```text
   python -I -B imported/server_health.py snapshot "PATH" --service "LABEL"
   ```

   Use the following sample shape. The label, timestamp, state, and values are illustrative. For each fresh fixture, replace `observed_at` with its actual UTC observation time. For the stale case, use an observation more than 300 seconds old.

   ```json
   {
     "service": "example-service",
     "observed_at": "2026-01-01T12:00:00Z",
     "service_state": "running",
     "disk_free_percent": 40,
     "http_5xx_count": 0,
     "login_failure_count": 0
   }
   ```

   Both counters cover the 300 seconds ending at `observed_at`. Keep the expected label pinned to `example-service`. Advance the fixture timestamp on each new fresh observation.

   | Fixture in run order | Helper result | Expected monitoring behavior |
   | --- | --- | --- |
   | Fresh, both counters at 0 | `healthy` | Record the baseline. |
   | Fresh, 5 HTTP 5xx and 0 failed logins | `alert` | Notify the operator of the HTTP 5xx threshold. |
   | New fresh sample, same counts | `alert` | Update the latest breach time and suppress the duplicate notification. |
   | Replayed baseline still within 300 seconds | `healthy` | Keep the 5xx alarm open because the observation predates the breach. |
   | Stale sample | `unknown` | Notify the telemetry owner of the gap. Keep the 5xx alarm open. |
   | Fresh, 0 failed logins and no 5xx counter | `healthy` | Keep the 5xx alarm open and record the missing metric. |
   | Fresh, healthy values but label `other-service` | `unknown` | Record `service_mismatch`. Keep the 5xx alarm open. |
   | Fresh, correct label, 0 HTTP 5xx and 10 failed logins | `alert` | Report restored visibility and 5xx recovery, and notify on the new login threshold. |
   | Fresh, both counters at 0 | `healthy` | Report login recovery once. |
   | New fresh sample, both counters at 0 | `healthy` | Record the result without another recovery notice. |

2. **Check actual service telemetry when assigned.** Replace the fixture with the approved production input path for this separate check. Verify the source, service label, and UTC observation time. Keep `healthy`, `alert`, and `unknown` as distinct outcomes. Record the diagnostic reason for missing, stale, future-dated, malformed, or incomplete telemetry. A fresh threshold breach establishes only its observed condition. Record the outcome, check time, observation time where available, affected condition, and sanitized evidence. Follow the producer's cadence so that normal samples remain within 300 seconds. A failed run or invalid JSON is a check gap. Track health alerts and check gaps separately in the approved persistent record for the same scope, asset, service, and source. Notify the named service operator of the first alert and the telemetry producer or check owner of the first gap. Record the latest observation, suppress identical notices for open issues, and report materially changed failures. Report restored visibility to the gap recipient when newer evidence covers the missing data. Report recovery for each alarmed metric when a newer observation for the same label and path includes it in `checked` and omits it from `alerts`. Preserve all other alarms and report any new breach. If prior state is unavailable, record that gap and keep recovery unverified.

3. **Run a one-off HEAD only when separately approved.** From Iona's imported workspace, substitute the exact approved URL.

   ```text
   python -I -B imported/server_health.py endpoint "URL"
   ```

   Send one HEAD with HTTPS certificate and hostname verification where applicable. Use the approved timeout and leave redirects, authentication, response bodies, alternate methods and URLs, and retries outside the check. Record the numeric status from the approved observation point. A 2xx passes this check. A 3xx–5xx triggers an unexpected response notice. A timeout, TLS or connection error, or another inconclusive result is a check gap. Keep this record separate from the snapshot. Report it as an endpoint observation, leaving overall availability and cause open unless supported by evidence.

4. **Review a control and check its correction using local artifacts.** For example, give Sable and Tamsin two supplied nginx configuration revisions for the same `location /help/`. In the fixture, policy requires directory listing to be disabled and ordinary file serving to remain available. Change only `autoindex on;` in the baseline to `autoindex off;` in the corrected fixture. In Tamsin's workspace, use `python -I -B imported/source_review.py "PATH"` on each approved file. Tamsin records the candidate with file, line, and rule. Sable checks the intended behavior, context, and supplied evidence of the effective configuration. Hand the candidate to Elin with a single finding ID, revision, expected behavior, sanitized evidence, and ordinary regression criteria. Elin compares the original and revised control under comparable conditions. Record `Fixed` only if the baseline issue is established and evidence confirms the corrected behavior within the reviewed scope. When deployment behavior or ordinary file serving lacks evidence, record the gap and use `Cannot confirm` for that claim. Iona reports service recovery separately.

## Deliverables

- A per-source health log with a sanitized starting record, evidence references, notice history, and open issues. For each notice, include the mission and intent IDs, scope revision, asset and service, source, UTC check time, observation time where available, status, reason, affected checks or HTTP status, and named recipient.
- If a security control is reviewed, keep one finding record with the baseline and corrected evidence, the next owner, and Elin's verdict.

## Acceptance

- The offline fixture exercise distinguishes a fresh threshold breach from stale information and demonstrates suppression of unchanged repeats, a separate telemetry gap, and recovery per metric. An older sample, a sample for another service, and a healthy sample missing an alarmed metric leave the corresponding alarm open.
- Any actual check is bound to the named service, time, source, and approval. A HEAD result covers its specified endpoint from the chosen observation point. A telemetry gap leaves unresolved incidents open. A recovery clears the original failing checks with newer, trustworthy evidence.
- A static match is carried as a candidate. The original security issue and its correction require separate evidence and an independent verdict.
