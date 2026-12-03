# Review checklist

## Before review

- [ ] Scope revision, asset IDs, artifact IDs, owner, purpose, and budget are recorded.
- [ ] Pin export dates and configuration revisions. Compare identity, storage, network, workload, and CI policy exports with the intended baseline. Check pipeline permissions, pinned dependencies, and trust restrictions.

## Before handoff

- [ ] Reconcile SBOM components and package locators with lockfiles and existing scanner reports. Record secret hygiene issues with a masked locator and route revocation to the system owner.
- [ ] Return affected resources, observed versus required configurations, evidence, and suggested changes. Send confirmed component versions to Threat Intel.
- [ ] Evidence identifiers, gaps, and the next owner are recorded in the intent result.
