---
name: static-application-security
description: "Review supplied Python, web application settings, and nginx configuration for security defects. Also covers static PR review, tool permissions, and third-party intake."
---

# Static application security

Read `imported/AGENTS.md`. Review the approved source or PR revision and identify affected entry points, trust boundaries, and missing controls.

1. Follow data from request, configuration, file, model, or tool input to the decision or write that consumes it. Include authorization, serialization, command and query interfaces, and outgoing data boundaries where the code reaches them. Look for actual controls and their error paths.
2. Check ingress and proxy configuration for trusted upstream identities, forwarding header policy, origin handling, and safe defaults. For AI changes, review tool permissions, confirmation authority, retrieval permissions, data egress, and how the application interprets tool output.
3. Use the bundled source reviewer and supplied static analysis results as leads. Preserve the affected revision and file location. Confirm candidates from source, including the effective configuration and any overrides. Keep the review offline and avoid executing supplied code.
4. Apply the [third-party intake checklist](references/third-party-intake.md) to supplied packages, scripts, and proposed integrations before any use. Do not execute code as part of intake.
5. Return the affected revision and locations, intended and observed control, evidence, uncertainty, remediation, and a safe regression assertion. Route evidence custody and independent verification to their owners.

## Run the bundled review

Use Python 3.10+ and a stable local copy of one supplied file or directory. Run from Tamsin's OpenBot workspace after ZIP import.

```text
python -I -B imported/source_review.py PATH
```

The reviewer reads UTF-8 `.py`, `.nginx`, and nginx-style `.conf` files. It flags literal TLS verification bypasses in imported Requests, HTTPX, and `ssl` calls. For a recognized Requests session, it also flags an assignment of `False` to the session's `verify` attribute. Other rules check for disabled secure session or CSRF cookie flags in Django settings and Flask config, and `autoindex on` directives in nginx. Runtime values, includes, and effective settings across deployment layers remain outside the check. It uses no application dependencies and opens no network connections.

Read `files[].status` in the JSON report. `candidate` includes a rule, file, line, and proposed remediation for each match. `clean` means the implemented rules found no match in the parsed file. `unchecked` names the reason a file or directory could not be covered. Review candidates even when the process exits `2` for incomplete coverage. A complete run exits `0` with no matches or `1` with candidates.

Scope the input before reading it. Limits are 256 directory entries, directory depth 8, 256 KiB per file, 4 MiB total, and 50 reported findings per file. Links and unsupported inputs are reported as unchecked. Share the minimum relevant location, rule, likely impact, and context for Sable or Elin to review.
