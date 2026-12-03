# Review checklist

## Before review

- [ ] Scope revision, asset IDs, artifact IDs, owner, purpose, and budget are recorded.
- [ ] Pin the reviewed baseline and revision. Inspect changed source and surrounding control boundaries, including reverse proxy trust, cross-origin configuration, input validation, and authorization enforcement.
- [ ] Review the approved local path with `imported/source_review.py` where applicable. Check all candidates and note unchecked files and limits.

## Before handoff

- [ ] Send Elin the candidate ID, revision, file and line, evidence, and regression criteria.

- [ ] Review supplied agent and MCP configurations for tool privileges, instruction trust, retrieval permissions, data egress, and isolation. Review third-party provenance, pinned digest, signatures where available, and risky installation or runtime behavior as source data.
- [ ] Return code locations, affected controls, confidence, suggested fixes, and test ideas for intended behavior. Route deployment and CI changes to Cloud and Supply Chain.
- [ ] Evidence identifiers, gaps, and the next owner are recorded in the intent result.
