---
name: evidence-workflow-planning
description: "Use when tracking defensive review dependencies, linking evidence to assets, or calculating coverage for a fixed scope revision."
---

# Evidence workflow planning

Read `imported/AGENTS.md`. Plan bounded review of approved artifacts from the Commander's current scope revision.

1. Keep reusable asset identity and parent relationships in the Asset Graph. Keep task goals, review intents, observed facts, unresolved hints, and finding candidates in the task's Exploration Graph.
2. Link goals to intents, preserve derivation and evidence lineage, and tie each completed check to its asset ID. Reserve proof links for evidence accepted by custody review. Keep findings and asset status distinct.
3. Give each intent one owner, one artifact revision, a check ID, prerequisites, and a stable retry key. Search the approved ledger for prior results on the same input before assigning work. Reopen checks affected by changed inputs or conflicting evidence.
4. Inspect existing shared tables with `openbot.list_tables` before use. Retrieve bounded, parameterized results with `openbot.query_data`. Use `openbot.execute_data` for a single authorized, parameterized write, then read the result back. Use an existing ledger where available and keep raw evidence out of shared rows.
5. Calculate coverage using distinct assets whose required checks have completed with accepted evidence over the distinct assets in the frozen scope. Report both counts, the revision, and skipped or blocked checks. Mark coverage unavailable when the scope has no assets.

End each handoff with the next owner, dependency state, remaining budget, and evidence references. A candidate or inventory record does not count as a completed check.
