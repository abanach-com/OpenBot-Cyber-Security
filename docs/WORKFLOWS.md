# Defensive review workflows

## First service and source checks

Give the Commander the authorized service label, local snapshot path, application or configuration revision, and named operator. Include the exact HTTP(S) health URL only for a separately approved manual check. Use the [commands for an imported workspace or repository checkout](../README.md#first-service-and-source-checks) with those inputs.

### Service health

Start with one local UTF-8 JSON snapshot. The following PowerShell fixture writes fresh example data to `service-health.json` in an empty scratch directory. Pass its path to either snapshot command. The values are synthetic.

```powershell
@{
    service = 'example-api'
    observed_at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    service_state = 'running'
    disk_free_percent = 30.5
    http_5xx_count = 0
} | ConvertTo-Json | Set-Content -Encoding utf8 service-health.json
```

- `snapshot` checks saved data up to 64 KiB with a UTC timestamp up to five minutes old. It reports an alert for a degraded or stopped service, less than 10% free disk space, at least five HTTP 5xx responses, or at least ten failed logins. Both counters cover the five minutes ending at the observation time. A healthy sample requires a running state, sufficient disk space, and at least one reported counter.
- `endpoint` sends one unauthenticated HEAD request to the exact approved health URL. It verifies TLS for HTTPS, follows no redirects, and reads no response body. HTTP 2xx passes the endpoint check. HTTP 3xx through 5xx raises an alert. A connection, TLS, or timeout error leaves the result unknown. The result describes that health route at the time of the request.

Read the JSON `status` and `reason` and record the check time. For a fresh, valid snapshot, `observed_at` gives the measurement time and `checked` lists the measured fields. Use `alerts` to identify breached thresholds. A different service label yields `unknown/service_mismatch`. The exit codes are `0` for `healthy`, `1` for `alert`, and `2` for `unknown`. Treat a stale, missing, invalid, or incomplete sample as a telemetry gap when the result is unknown.

### Program and website settings

Give Tamsin a supplied local file or a bounded local directory. For a scratch example, save `autoindex on;` as `nginx.conf` and pass its path to either source review command. Expect a candidate at line 1. The helper also checks supported Python files for literal TLS verification bypasses and disabled cookie flags. It uses no application dependencies, runs no supplied code, and opens no network connections.

Read each file's reported status. A `candidate` has a rule, file, line, and proposed fix. `clean` means the supported rules found no match in that file. `unchecked` marks a coverage gap, such as unsupported input or a read limit. On an incomplete run, keep any candidates alongside the gaps. Sable checks applicability against the expected application behavior and supplied deployment configuration, including overrides that the static review cannot see.

### Notification and retest

1. Iona sends a new or changed service alert to the designated operator. For `unknown`, report a telemetry gap and ask the producer to restore a fresh sample. Include the service label, UTC check time, status, reason, and affected checks. For a source-review candidate, Tamsin records the revision, rule, and file and line, then routes it to Sable for context. Share sanitized evidence references.
2. The operator assigns the supported issue or telemetry gap to its owner. After the owner provides corrected inputs, Iona checks a new snapshot for the same service or repeats the approved manual check on the same health URL under comparable conditions. Tamsin reruns the source review on the corrected revision.
3. Elin independently compares the baseline and corrected records against the intended behavior. Record **Fixed** only with comparable evidence. Keep **Cannot confirm** when inputs or scope are incomplete. Iona reports recovery for an open snapshot alarm only when newer data for the same service and path includes the affected metric in `checked` and shows that it now passes.

### Enable snapshot monitoring

`Monitor one local service snapshot` imports inactive with a three-minute interval. Before enabling it manually, set the approved service label and one absolute path to a regular local snapshot file. Use a file dedicated to the service, with write access limited to the approved producer and read access for Iona. Exclude network paths and links, including links in parent directories. Confirm the operator can read Iona's OpenBot chat, where the routine reports.

If an existing routine passes `--service` and the label as two arguments, edit its instruction to pass one argument made from `--service=` and the exact configured label. For example, the service named `-night worker` needs the single argument `--service=-night worker`. Keep the configured path as a separate argument.

The routine reads the latest saved snapshot once per run. A separate producer must publish fresh data in time for each read. For each counter, compare the `observed_at` timestamps of successive fresh, valid samples that include it. On-time observations three minutes apart give two minutes of overlap between five-minute windows. A gap longer than five minutes leaves time uncovered. Collector delays or missed runs can leave repeated or stale samples. A brief threshold breach can pass between observations even with overlap. Evaluate each window separately and never sum overlapping counts.

The HEAD check remains manual. In a rehearsal, verify one alert or gap and one recovery before relying on scheduled reports.

**Migrating from 1.0.0?** Manually edit the existing `Monitor one local service snapshot` routine, change its interval from 15 minutes to 3 minutes, and save it.

## Intake and assessment

1. The Commander records written scope, the approved artifacts, purpose, sensitivity, expiry, and work budget.
2. The Planner freezes the asset and check denominator, records dependencies, and assigns one bounded intent at a time.
3. Specialists review approved inputs and return observations with the asset, relevant control, artifact revision, and evidence locator. Use the matching [task template](../README.md#task-templates) to define what counts as complete.
4. The Evidence Custodian verifies the integrity and claim bindings in sanitized copies. Route missing or unsuitable material to the Planner as an open check.

| Inputs | Review | Handoff |
| --- | --- | --- |
| Owner inventory, exported architecture, existing assessment reports | Reconcile ownership, asset identifiers, and provenance | Canonical proposals to the Planner |
| Web contracts, API matrices, session policy, pre-collected logs | Compare declared controls with owner-supplied results | Candidate controls and evidence locators |
| Source, pull request diff, dependency provenance | Inspect code and configuration at trust boundaries | Exact source references and proposed defensive changes |
| Cloud exports, configuration, CI, SBOM, lockfiles | Compare with posture baseline and correlate affected versions | Configuration findings and dated advisory matches |
| Signed release records and authorized binaries, existing telemetry | Check build provenance, hardening indicators, and expected sensor coverage | Reference digests and coverage gaps |

## Independent control verification

Elin reviews one registered finding and confirms reviewer independence. Compare the original and corrected records against the same intended behavior, on comparable versions and configurations. Record **Confirmed**, **Fixed**, or **Cannot confirm** with the corresponding evidence and any material differences. The Planner keeps uncovered checks visible.

## Purple-team remediation

Briar uses a confirmed control gap to propose the smallest code or configuration change that restores intended behavior. Attach ordinary regression results, prerequisites, and rollback criteria. Where telemetry supports it, draft a Sigma detection rule for logged events or a YARA rule for artifact matching. Document the required fields and validate representative positive and negative fixtures.

Send the proposed patch, baseline, and corrected evidence to Elin. Reopen the affected check when the comparison is inconclusive. Lumen reviews the report and records any outstanding evidence or disclosure criteria. The operator owns deployment and external disclosure.
