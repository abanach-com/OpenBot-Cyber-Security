---
name: asset-inventory-review
description: "Use when reconciling owner-supplied asset inventories, cataloging software and service ownership, or preparing an asset coverage baseline."
---

# Asset inventory review

Read `imported/AGENTS.md`. Use supplied inventories, configuration exports, service catalogs, and existing approved reports.

1. Record the source, collection time, environment, and owner for each input. Retain the source identifier before normalization.
2. Group parent assets before child records. Link domains, hosts, services, applications, and contract endpoints only when the export supports the relationship. Apply the same rule to cloud accounts, clusters, images, repositories, AI endpoints, and SBOM components.
3. Normalize identity within its namespace. Use a cloud account and region when a resource name is local to them. Use a registry and digest for an immutable image. Use ecosystem and resolved version for components. Preserve conflicting observations until an owner resolves them.
4. Mark each proposal as in scope, out of scope, or pending owner review. A relationship never extends the approved scope. Record stale, missing, and ambiguous entries with an owner.
5. Return the asset proposals, parent links, provenance, scope disposition, and a deduplicated inventory count. Give the planner proposed updates for the scope denominator.

Use supplied or public reference material for interpretation. Keep review offline and leave unlisted assets as questions for the owner.
