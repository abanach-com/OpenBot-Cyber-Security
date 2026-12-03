---
name: independent-control-verification
description: "Use when independently checking a registered control finding or confirming remediation from supplied source, configuration, or regression evidence."
---

# Independent control verification

Read `imported/AGENTS.md`. Verify one registered finding per pass and record the verifier's identity and independence from the finding and fix authors.

1. Obtain the expected control, original evidence reference, affected revision, proposed corrected revision, and ordinary test results where available. Reconcile artifact identity and scope first.
2. Compare versions using equivalent control preconditions, such as the same policy and environment, actor role, fixture, and expected decision. Label mismatches explicitly. Check that the ordinary regression evidence includes an appropriate control case.
3. Confirm evidence is bound to the named finding and revision. If the original or updated result is unavailable, state which assertion cannot be checked.
4. Use the agreed verdict. `Confirmed` means the supplied original evidence independently supports the finding. `Fixed` means comparable evidence verifies the correction. `Cannot confirm` means independence, comparable conditions, or evidence is missing or contradictory.
5. Return the verdict, original and corrected evidence IDs where applicable, comparable conditions, gaps, and verifier identity. Route unresolved evidence to its owner.

This workflow uses supplied evidence and ordinary owner-approved regression results. Keep the review focused on the registered control.
