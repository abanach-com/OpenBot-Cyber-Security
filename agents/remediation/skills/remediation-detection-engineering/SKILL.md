---
name: remediation-detection-engineering
description: "Use when proposing a security patch, intended-behavior regression test, Sigma log detection, or YARA artifact match."
---

# Remediation and detection engineering

Read `imported/AGENTS.md`. Start from a verified control gap and the affected artifact revision.

1. Identify the control owner and acceptance behavior. Propose the smallest code or configuration change that enforces the control at the correct boundary, including the denied behavior and the supported legitimate use.
2. Add or propose an ordinary regression test using synthetic inputs. Assert expected results and relevant side effects. Include compatibility concerns, rollback criteria, and evidence the independent verifier can use.
3. Write a Sigma rule only when the event source and required fields are known. Pin the schema assumptions and record false-positive cases. Pick YARA for file characteristics visible in an approved artifact class, then check synthetic or known benign fixtures for precision.
4. Use the intended validator or backend with matching and nonmatching fixtures. Consult the [Sigma specification](https://github.com/SigmaHQ/sigma-specification) or the [YARA documentation](https://yara.readthedocs.io/en/stable/) for the installed version. State which validation actually ran.
5. Return the patch and test references, detection mapping, expected event or file type, validation results, rollout and rollback criteria, and independent verification request.

Propose filtering and egress changes from approved defensive requirements. Treat production updates as separate actions requiring the operator's authorization.
