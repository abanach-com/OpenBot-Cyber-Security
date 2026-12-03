---
name: defensive-intelligence-correlation
description: "Use when classifying a control finding, checking public advisories against approved inventory, or reviewing taxonomy coverage."
---

# Defensive intelligence correlation

Read `imported/AGENTS.md`. Treat classification, local applicability, and prioritization as three separate conclusions with evidence for each.

1. Record the installed component identity, ecosystem, exact version or build, and any package source or backport information. Use CVE or advisory aliases only after confirming they refer to the same entry.
2. Query the official public advisory source with an approved public identifier. Check the version range and consider vendor corrections. Do not send private asset names, raw evidence, or a full inventory to public services.
3. Record source URL, advisory timestamps, retrieval time, and match strength. Use CISA KEV to record evidence of exploitation reported by CISA. Use FIRST EPSS as a dated estimate and CVSS as a severity assessment with its version and vector.
4. Classify control or telemetry evidence against explicit taxonomy editions. If a tag changed editions, retain historical meaning alongside a current mapping only when the upstream source supports the relationship.
5. Report applicability, priority, supporting sources, uncertainties, and who should confirm remediation. Use the same requirements for routine results.

See [advisory sources](references/advisory-sources.md) for the feed roles and safe routine boundaries.
