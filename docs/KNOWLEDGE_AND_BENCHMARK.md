# Knowledge and benchmarks

## Offline taxonomy lookup

The bundled index includes selected identifiers and source links for MITRE ATT&CK Enterprise, MITRE ATLAS, MITRE CWE, and the OWASP Web Security Testing Guide, API Security Top 10, and LLM Top 10. Cite the source edition and identifier with each mapping. Keep local observations and affected versions with the finding evidence.

```sh
python -B -m toolkit.knowledge_pack CWE-862 --index knowledge/catalog.json
```

For broader coverage, follow the [rebuild guide](../knowledge/README.md) using the release references in [source-releases.json](../knowledge/source-releases.json). Review the [upstream terms](../knowledge/licenses/README.md) and [notice](../knowledge/NOTICE) before redistributing source snapshots or derived indexes.

## Public advisory correlation

Use the [advisory commands](../toolkit/README.md) for CISA Known Exploited Vulnerabilities (KEV), FIRST Exploit Prediction Scoring System (EPSS), and Open Source Vulnerabilities (OSV). KEV records known exploitation, EPSS provides a dated probability and percentile, and OSV matches public package names and versions. Keep version match, advisory priority, date checked, and local exposure evidence in distinct fields.

## Report and benchmark review

Lumen evaluates disclosure drafts against the operator’s policy and the accepted evidence register. Keep reviewer and subject model identities available for independence checks. Record supported versions, confirmed impact with a denominator, case eligibility, and claim evidence.

Use [TASK-09](../tasks/TASK-09-OFFLINE-BENCHMARK.md) for synthetic review records. Freeze the expected result corpus and rubric. The harness scores four gates per case.

| Gate | Expected match |
| --- | --- |
| Component | The named component under review |
| Class | The expected control or finding class |
| Keywords | The required labels in the oracle |
| Proof | Accepted evidence digests |

Compare candidate and verified results separately. Use the falsification check to confirm that removing a required field affects the intended gate. The reported Wilson 95% confidence interval describes the verified pass proportion for the scored corpus. Record the corpus digest and denominator alongside it.
