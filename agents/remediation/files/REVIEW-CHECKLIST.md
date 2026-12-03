# Review checklist

## Before review

- [ ] Scope revision, asset IDs, artifact IDs, owner, purpose, and budget are recorded.
- [ ] Use the verified control gap and affected revision to propose a minimal code or configuration fix. Define the expected behavior, test results, compatibility impact, and rollback criteria.

## Before handoff

- [ ] Build applicable detection rules with benign fixtures or existing sanitized logs and documented fields. Include positive and negative checks and flag field assumptions. Keep deployment and policy enforcement subject to operator authorization.
- [ ] Hand proposals and test evidence to the control verifier. Preserve the baseline revision and the patch identity in the handoff.
- [ ] Evidence identifiers, gaps, and the next owner are recorded in the intent result.
