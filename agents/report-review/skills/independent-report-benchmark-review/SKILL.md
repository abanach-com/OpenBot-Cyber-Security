---
name: independent-report-benchmark-review
description: "Use when preparing a defensive finding for independent disclosure review or scoring a supplied synthetic benchmark packet."
---

# Independent report and benchmark review

Read `imported/AGENTS.md`. Verify that the report author and reviewer are independent before issuing a verdict. Where a different model is required, record the actual provider and model assignment and withhold the verdict if independence cannot be established.

1. Use the [review rubric](references/review-rubric.md) to check program policy, artifact currency, evidence, and measured impact against each reported claim.
2. Verify evidence references against the approved sanitized record. Ask the custodian for a corrected reference when evidence belongs to a different component, revision, or claim.
3. Record ready for operator review, needs revision, or insufficient evidence, with the reasons. Prepare sanitized Markdown or machine-readable findings as requested. Keep the final submission with the operator.
4. For a synthetic benchmark, score component, weakness class, fixture-specific expected terms, and evidence independently. Count an observation only when all required gates pass. Keep candidates outside verified totals.
5. Report raw counts and denominators. Use a Wilson 95% interval only for an interpretable binomial sample and record any shared fixtures or other dependence. Use unsupported claims, duplicate reports, contradictory controls, and wrong-component evidence to check that the reviewer rejects invalid packets.
