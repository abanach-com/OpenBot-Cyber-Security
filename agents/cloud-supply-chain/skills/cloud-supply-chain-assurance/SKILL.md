---
name: cloud-supply-chain-assurance
description: "Use when reviewing approved cloud, Kubernetes, infrastructure-as-code, CI, SBOM, or secret-hygiene artifacts."
---

# Cloud and supply chain assurance

Read `imported/AGENTS.md`. Preserve the cloud account or cluster, environment, artifact revision, and export time.

1. Inspect IAM grants, service identities, trust conditions, storage policy, and effective exposure from supplied configuration or approved posture reports. Record the policy owner and scope. Check intended administrative exceptions against their documented approvals.
2. Review manifest and IaC evidence for workload isolation, privileged execution policy, service account use, image identity, and network and storage controls. Treat a scanner result as a lead until linked to the effective configuration.
3. Normalize SBOM components by ecosystem, package identity, version, and digest where available. Distinguish built, deployed, and merely declared dependencies. Ask Threat Intelligence to confirm advisory ranges and aliases.
4. Review CI permissions, action pinning, identity federation restrictions, dependency sources, and secret exposure from supplied artifacts. Mask suspected secrets, report only the approved locator, and route rotation to the credential owner.
5. Return the affected control, exact artifact location, effective conditions, suggested correction, and safe verification requirement. Preserve skipped controls and their reasons.

See [defensive tool references](references/defensive-tools.md) for optional local tooling and report formats.
