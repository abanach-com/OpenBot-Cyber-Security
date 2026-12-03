# Architecture

The team runs in **[OpenBot](https://github.com/nightly-labs/openbot)**. The [OpenBot Agent import guide](https://github.com/nightly-labs/openbot/blob/main/docs/architecture/agents.md#agent-import) defines the manifest that associates each agent with a workspace charter and skills.

## Mission state and handoffs

Vesper records the authorized objective, operator, scope revision, approved artifacts, expiry, budget, and acceptance checks. Meridian assigns one owner to each defensive review intent and records its prerequisites and outcome. Each handoff carries the mission, intent, scope revision, asset IDs, artifact revisions or digests, evidence IDs, outstanding checks, and next owner. The [agent roster](../README.md#agent-roster) identifies who owns each output.

| Record | Owner | Review obligation |
| --- | --- | --- |
| Scope revision | Vesper | Define permitted actions, inputs, and the closure criteria. |
| Asset lineage and review coverage | Meridian | Reconcile inventory proposals and preserve the approved denominator. |
| Control observation | Assigned specialist | Name the expected behavior and artifact version with the candidate finding. |
| Evidence binding | Quill | Match the observation to sanitized records and preserve provenance. |
| Control verdict | Elin | Compare evidence under comparable conditions and record reviewer independence. |
| Remediation proposal | Briar | Provide a fix, intended-behavior tests, and applicable detection guidance. |
| Report disposition | Lumen | Check affected version, support for claims, and readiness for operator review. |

## Linked graphs

- **Asset Graph.** Shared SQLite inventory tracks domains, network identifiers, services, apps, endpoints, cloud accounts and resources, Kubernetes clusters, images, repositories, AI endpoints, and software bill of materials (SBOM) components. Use the context field when otherwise identical labels refer to different environments.
- **Exploration Graph.** Per-mission records represent `goal`, `intent`, `fact`, `hint`, and `finding`. Typed edges `spawns`, `derived_from`, `yields`, and `proves` retain the relationship between those records. The ledger can list pending intents and search within a mission.
- **Check anchors.** An anchor joins a review record to an asset and check in a frozen scope revision. Each required check uses its latest disposition. An asset counts as reviewed after all its required checks have accepted evidence. Coverage is reviewed assets divided by in-scope assets. Report both counts and the revision. An empty scope has no percentage.

The [toolkit reference](../toolkit/README.md) lists the available ledger commands. OpenBot coordinates handoffs through its channel. The operator or Planner records the accepted state in the SQLite ledger.

## Change handling

Keep the same mission and intent identifiers when resuming an interrupted review. Preserve prior evidence and record new check outcomes as they become available. Start a new scope revision when its asset set or required checks change. Keep scope approvals with the Commander and closure decisions with the operator and Commander.

Follow the [guardrails](GUARDRAILS_AND_SANDBOX.md) for workspace, evidence, and output boundaries.
