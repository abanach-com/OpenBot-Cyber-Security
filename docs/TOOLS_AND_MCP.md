# Tools and MCP

Python 3.10 or later supplies the [standard-library toolkit](../toolkit/README.md). The optional tools below run independently of the toolkit. Use approved local inputs and supplied reports, and record tool and ruleset versions with the evidence.

| Tool | Defensive input and output |
| --- | --- |
| [Semgrep](https://semgrep.dev/docs/cli-reference/) | Local source and reviewed rules. JSON or SARIF code findings. |
| [Gitleaks](https://github.com/gitleaks/gitleaks#commands) | Authorized source or Git history. Sanitize report contents before sharing. |
| [Syft](https://oss.anchore.com/docs/guides/sbom/formats/) | Local approved inputs. SPDX or CycloneDX software inventory. |
| [Grype](https://oss.anchore.com/docs/reference/grype/cli/) | Supplied SBOM. JSON or SARIF dependency findings. |
| [Trivy](https://trivy.dev/latest/docs/target/filesystem/) | Approved local filesystem. Vulnerability or misconfiguration report. |
| [OSV-Scanner](https://google.github.io/osv-scanner/usage/) | Approved public package identities or local lockfiles. Advisory results. |
| [Checkov](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html) | Local infrastructure definitions. Configuration findings. |
| [Prowler](https://docs.prowler.com/user-guide/cli/tutorials/reporting) | Supplied cloud posture reports. CSV or OCSF JSON. |
| [Kubescape](https://github.com/kubescape/kubescape/blob/master/docs/getting-started.md#output-formats) | Supplied Kubernetes manifests or posture reports. JSON or SARIF. |
| [REA](https://github.com/morluto/rea) | Optional MCP connection for static hardening inspection of approved local binaries. |
| [Sigma CLI](https://github.com/SigmaHQ/sigma-cli) | Reviewed detection rules and the chosen target backend and data pipeline. |
| [YARA](https://yara.readthedocs.io/en/stable/commandline.html) | Reviewed rules and benign local test fixtures. |

SARIF is a structured format for sharing findings from static analysis tools. Retain the source revision, configuration, and input digest needed to interpret each report. Confirm whether an optional tool updates vulnerability data or transmits identifiers before using it.

## OpenBot integration

Use channel handoffs for scope, work ownership, evidence IDs, and review outcomes. Use confirmation cards for scope approvals that require an operator decision. Keep private data in its approved evidence location.

Configure an optional MCP server using its upstream instructions and the narrowest available permissions. Expose only the capabilities required by the assigned role, such as static artifact metadata for the artifact analyst. A successful import establishes the roster, workspace charters, and skills. Check connector access separately before assigning a task that depends on it. [OpenBot Agent import guide](https://github.com/nightly-labs/openbot/blob/main/docs/architecture/agents.md#agent-import)
