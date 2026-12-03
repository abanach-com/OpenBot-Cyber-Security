---
name: application-controls-review
description: "Review supplied website and API control evidence, session settings, and server configuration. Confirm the context of local static review candidates."
---

# Application controls review

Read `imported/AGENTS.md`. Work from owner-provided REST, GraphQL, WebSocket, or SOAP contracts, access matrices, and ordinary regression results.

1. Create a contract inventory with operation, resource, action, actor classes, tenant boundary, and evidence for the authorization enforcement point. Record whether policy applies per resource, function, or returned and writable property.
2. Review token issuer, intended recipient, expiry, logout and rotation policy, plus request origin, redirect, outbound destination, and input validation requirements where relevant. Identify missing policy and inconsistent enforcement in supplied artifacts.
3. Compare the expected decisions to owner-supplied test results using approved synthetic actors and records. Check that the ordinary regression suite asserts response filtering and absence of state changes for disallowed actions. Record uncovered cases as proposed control assertions.
4. Review supplied web settings and reverse-proxy configuration as local text. For session cookies, identify where `Secure` and `HttpOnly` are set and whether application settings or the proxy override them. For directory listing, inspect nginx parent and location settings in the supplied files. Record missing layers and keep secrets and session material out of notes and reports.
5. Hand off source defects with relevant locations to AppSec. Request evidence bindings from the custodian and return the control outcome, check coverage, and any gaps to the planner.

Use the [control matrix](references/control-matrix.md) for a compact review checklist.

For source or configuration triage, give Tamsin the explicit local path, revision, and relevant control expectations. Tamsin runs `python -I -B imported/source_review.py PATH` in the AppSec workspace and returns candidate, clean, and unchecked inputs. Check the context of each candidate against the supplied configuration and regression evidence. A clean file covers only the bundled rules. Carry unchecked inputs into the coverage gaps and route independently verifiable fixes to Elin. This workflow uses supplied static evidence and makes no live requests.
