# Defensive tool references

Use the installed version's documentation and work with approved local inputs or supplied reports. The following tools are optional.

| Tool | Evidence type |
| --- | --- |
| [Syft](https://oss.anchore.com/docs/guides/sbom/formats/) | SPDX JSON or CycloneDX JSON SBOM |
| [Grype](https://oss.anchore.com/docs/reference/grype/cli/) | Advisory results against a supplied SBOM in JSON or SARIF |
| [Trivy](https://trivy.dev/latest/docs/target/filesystem/) | Local project or saved artifact findings |
| [Checkov](https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html) | Infrastructure-as-code findings in JSON or SARIF |
| [Prowler](https://docs.prowler.com/user-guide/cli/tutorials/reporting) | Approved cloud posture report in CSV or OCSF JSON |
| [Kubescape](https://github.com/kubescape/kubescape/blob/master/docs/getting-started.md#output-formats) | Kubernetes posture report in JSON or SARIF |
| [Gitleaks](https://github.com/gitleaks/gitleaks#commands) | Secret-hygiene findings requiring report redaction before sharing |

Record input revision and digest, tool and ruleset version, and skipped checks. Confirm any externally advertised vulnerability database update behavior before running a local review.
