# OpenBot Cyber Security

A 12-agent defensive security team for **[OpenBot](https://github.com/nightly-labs/openbot)**. Use it to review source code and supplied security artifacts, tie findings to evidence, verify proposed fixes independently, and produce reports with measurable coverage. The team uses the [OpenBot Agent import format](https://github.com/nightly-labs/openbot/blob/main/docs/architecture/agents.md#agent-import).

## Install in OpenBot

1. **Import the team ZIP.** Download `openbot-cyber-security.zip` from [Releases](https://github.com/abanach-com/OpenBot-Cyber-Security/releases) when an asset is available, or [build it locally](#build-and-check-the-import-zip). In OpenBot, open **Server settings → Import**, choose the ZIP, and select the agents and channel. Check that the selected agents have their skills and `imported/AGENTS.md` before assigning work.
2. **Paste the setup prompt.** Copy the prompt from [BOOTSTRAP.md](BOOTSTRAP.md) into a setup agent with permission to configure your OpenBot server. Provide access to a reviewed repository checkout.
3. **Install individual skills.** Open the GitHub skill installer and paste one folder URL from the [skills catalog](#skills-catalog). Assign the skill to an agent and give that agent its [workspace charter](agents).

## Authorized use

Use the team only with artifacts you are authorized to review from owned infrastructure, approved labs, or an engagement or vulnerability disclosure program (VDP) with written scope. Follow applicable law, engagement terms, and data-handling requirements. The operator is responsible for scope, handling and retaining evidence, and external disclosure. Unauthorized scanning and access are prohibited.

## First service and source checks

Use Python 3.10 or later. Give Vesper the approved service label, the local telemetry and source paths, and the exact health URL if you want a manual endpoint check. Put the supplied JSON snapshot and application file or configuration where the appropriate agent can read them. The examples use the service label `example-api` and the files `service-health.json` and `nginx.conf` in the current directory. Use the exact label recorded in the supplied snapshot. Use the loopback URL only if your approved local service exposes that health route.

**After ZIP import**, confirm Iona has `imported/server_health.py` and Tamsin has `imported/source_review.py`. Run each command from the named agent's workspace.

```sh
# Iona
python -I -B imported/server_health.py snapshot service-health.json --service example-api
python -I -B imported/server_health.py endpoint http://127.0.0.1:8080/health

# Tamsin
python -I -B imported/source_review.py nginx.conf
```

**From the repository root**, use the same inputs and run the helpers directly.

```sh
python -I -B agents/artifact-assurance/files/server_health.py snapshot service-health.json --service example-api
python -I -B agents/artifact-assurance/files/server_health.py endpoint http://127.0.0.1:8080/health
python -I -B agents/appsec/files/source_review.py nginx.conf
```

Iona reads one saved snapshot or sends one manual HTTP HEAD request to the supplied URL without following redirects. Tamsin reviews supported local Python and nginx files. Sable checks the application context, and Elin independently compares the baseline and corrected evidence. The [first-run workflow](docs/WORKFLOWS.md#first-service-and-source-checks) shows sample inputs, result meanings, and when to notify the operator.

Iona's `Monitor one local service snapshot` routine imports inactive with a three-minute interval. Set the approved service label and local snapshot path, confirm the operator can read Iona's OpenBot chat, then enable it manually. On-time observations three minutes apart give two minutes of overlap for the five-minute counters. Check the [monitoring limits](docs/WORKFLOWS.md#enable-snapshot-monitoring) before relying on alerts.

**Migrating from 1.0.0?** Manually edit the existing `Monitor one local service snapshot` routine, change its interval from 15 minutes to 3 minutes, and save it.

## Team workflow

The shared Asset Graph keeps inventory and lineage. Each mission has an Exploration Graph that records goals, bounded review intents, observations, and findings. An anchor joins an observation to an asset, its approved scope revision, and a required check. Coverage counts assets with accepted evidence for every required check.

```mermaid
flowchart LR
    subgraph Assets["Shared Asset Graph"]
        A["Inventory and lineage"] --> S["Frozen scope and required checks"]
    end
    subgraph Review["Per-mission Exploration Graph"]
        G["Goal"] --> I["Review intent"]
        I --> F["Fact or unresolved hint"]
        F --> C["Finding candidate"]
    end
    F --> E["Evidence and check anchor"]
    E --> S
    S --> M["Reviewed assets / in-scope assets"]
```

```mermaid
flowchart LR
    V["Vesper approves scope"] --> P["Meridian assigns review"]
    P --> W["Specialist assesses supplied artifacts"]
    W --> Q["Quill binds sanitized evidence"]
    Q --> E["Elin verifies the control"]
    E -->|Confirmed control gap| B["Briar proposes a fix and detection"]
    B -->|Corrected evidence| E
    E -->|Recorded verdict| L["Lumen reviews the report"]
    L --> V
    E -->|Evidence gap| P
```

See the [architecture](docs/ARCHITECTURE.md), [workflow guide](docs/WORKFLOWS.md), and [guardrails](docs/GUARDRAILS_AND_SANDBOX.md) for handoff and review criteria.

## Agent roster

| Agent | Title | Owned deliverable | Skill |
| --- | --- | --- | --- |
| Vesper — Security Commander | Mission Intake, Scope Approval, and Closure | Approved scope revision and closure record | [Mission governance](agents/commander/skills/mission-governance/SKILL.md) |
| Meridian — Evidence Workflow Planner | Asset Graph, Exploration Graph, and Coverage | Durable review ledger and scoped coverage rollup | [Evidence workflow planning](agents/planner/skills/evidence-workflow-planning/SKILL.md) |
| Rowan — Asset Inventory Analyst | Inventory Provenance and Coverage Baselines | Canonical inventory proposals with provenance | [Asset inventory review](agents/inventory/skills/asset-inventory-review/SKILL.md) |
| Sable — Application Controls Reviewer | Web, API, and Session Policy Review | Web, API, and session control matrix | [Application controls review](agents/application-controls/skills/application-controls-review/SKILL.md) |
| Quill — Evidence Custodian | Offline Traffic Review and Evidence Integrity | Sanitized evidence index and claim bindings | [Evidence custody](agents/evidence/skills/evidence-custody/SKILL.md) |
| Tamsin — Source and PR Security Reviewer | Static AppSec, Agent Integration, and Dependency Intake | Source and PR findings with dependency intake decisions | [Static application security](agents/appsec/skills/static-application-security/SKILL.md) |
| Iona — Binary and Telemetry Assurance Analyst | Artifact Provenance, Release Verification, and Sensor Coverage | Artifact verification and telemetry coverage report | [Artifact telemetry assurance](agents/artifact-assurance/skills/artifact-telemetry-assurance/SKILL.md) |
| Maren — Cloud and Supply Chain Auditor | Cloud, Kubernetes, IaC, SBOM, and CI Posture | Configuration and dependency posture report | [Cloud supply chain assurance](agents/cloud-supply-chain/skills/cloud-supply-chain-assurance/SKILL.md) |
| Neris — Threat Intelligence Analyst | Advisory Correlation and Taxonomy Provenance | Version-aware advisory matches with source dates | [Defensive intelligence correlation](agents/threat-intel/skills/defensive-intelligence-correlation/SKILL.md) |
| Briar — Remediation and Detection Engineer | Security Fixes, Regression Tests, and Detection Rules | Proposed fix, regression tests, and applicable detection rules | [Remediation and detection engineering](agents/remediation/skills/remediation-detection-engineering/SKILL.md) |
| Elin — Independent Control Verifier | Independent Evidence and Fix Verification | Independent control verdict and comparison record | [Independent control verification](agents/control-verifier/skills/independent-control-verification/SKILL.md) |
| Lumen — Report and Benchmark Reviewer | Disclosure Quality, Output Hygiene, and Offline Benchmarking | Report disposition and benchmark scorecard | [Independent report and benchmark review](agents/report-review/skills/independent-report-benchmark-review/SKILL.md) |

## Skills catalog

| Agent | GitHub folder URL |
| --- | --- |
| Vesper | [mission-governance](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/commander/skills/mission-governance) |
| Meridian | [evidence-workflow-planning](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/planner/skills/evidence-workflow-planning) |
| Rowan | [asset-inventory-review](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/inventory/skills/asset-inventory-review) |
| Sable | [application-controls-review](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/application-controls/skills/application-controls-review) |
| Quill | [evidence-custody](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/evidence/skills/evidence-custody) |
| Tamsin | [static-application-security](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/appsec/skills/static-application-security) |
| Iona | [artifact-telemetry-assurance](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/artifact-assurance/skills/artifact-telemetry-assurance) |
| Maren | [cloud-supply-chain-assurance](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/cloud-supply-chain/skills/cloud-supply-chain-assurance) |
| Neris | [defensive-intelligence-correlation](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/threat-intel/skills/defensive-intelligence-correlation) |
| Briar | [remediation-detection-engineering](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/remediation/skills/remediation-detection-engineering) |
| Elin | [independent-control-verification](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/control-verifier/skills/independent-control-verification) |
| Lumen | [independent-report-benchmark-review](https://github.com/abanach-com/OpenBot-Cyber-Security/tree/main/agents/report-review/skills/independent-report-benchmark-review) |

## Task templates

Give the Commander the mission objective, written scope, approved source artifacts, asset IDs, and review budget. Each template specifies the inputs, reviewer, and acceptance criteria.

| Task | Review |
| --- | --- |
| [TASK-01](tasks/TASK-01-ASSET-INVENTORY.md) | Inventory and coverage reconciliation |
| [TASK-02](tasks/TASK-02-WEB-API-CONTROLS.md) | Web and API controls |
| [TASK-03](tasks/TASK-03-SESSION-EVIDENCE.md) | Session policy and pre-collected evidence |
| [TASK-04](tasks/TASK-04-SOURCE-PR-REVIEW.md) | Source and pull request security |
| [TASK-05](tasks/TASK-05-CLOUD-SBOM-POSTURE.md) | Cloud, infrastructure, and software supply chain |
| [TASK-06](tasks/TASK-06-ARTIFACT-TELEMETRY.md) | Artifact provenance and endpoint telemetry |
| [TASK-07](tasks/TASK-07-CONTROL-REPORT-REVIEW.md) | Independent control verification and disclosure review |
| [TASK-08](tasks/TASK-08-FIX-DETECTION.md) | Remediation and detection rules |
| [TASK-09](tasks/TASK-09-OFFLINE-BENCHMARK.md) | Offline review benchmark |

## Toolkit quickstart

From the repository root, use Python 3.10 or later. These examples use an in-memory SQLite database and the bundled taxonomy index.

```sh
python -B -m toolkit.dual_graph ":memory:" asset app example-app --context demo
python -B -m toolkit.knowledge_pack CWE-862
```

The [CLI reference](toolkit/README.md) covers scope checking, offline HTTP archive evidence, source intake, advisory correlation, disclosure review, and benchmarking. See [knowledge and benchmarks](docs/KNOWLEDGE_AND_BENCHMARK.md) for interpretation and upstream notices.

| Review area | Optional tools or connection |
| --- | --- |
| Source, secrets, and infrastructure-as-code | Semgrep, Gitleaks, Checkov |
| SBOM, packages, and cloud posture | Syft, Grype, Trivy, OSV-Scanner, Prowler, Kubescape |
| Supplied binaries and sanitized telemetry | REA MCP static hardening inspection, Sigma CLI, YARA |
| Approvals and coordination | OpenBot confirmation cards and channel handoffs |

See [tools and MCP](docs/TOOLS_AND_MCP.md) for supported inputs, upstream references, and boundaries.

## Build and check the import ZIP

Install the validation dependencies once. The validator and tests run offline after setup.

```sh
python -m pip install -r scripts/requirements-validation.txt
python -B -m unittest discover -v
python -B scripts/validate_team.py
python -B scripts/build_openbot_zip.py
python -B scripts/validate_team.py --archive dist/openbot-cyber-security.zip
```

The ZIP contains the root manifest, MIT license, and declared workspace files, skills, and avatars. The builder sorts entries, fixes timestamps to January 1, 1980, and normalizes packaged text to UTF-8 with LF line endings. Build from the same source twice to compare SHA-256 digests. Use a repository checkout for the Python toolkit, task templates, and guides.

## License

The original code and documentation are available under the [MIT License](LICENSE). See the [knowledge notice](knowledge/NOTICE) for upstream sources and terms.
