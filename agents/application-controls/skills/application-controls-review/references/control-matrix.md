# Application control matrix

| Boundary | Expected evidence |
| --- | --- |
| Identity and session | Documented token scope, issuer and intended recipient, expiry, session rotation events, and revocation behavior |
| Object and tenant | Policy binds a resource decision to actor, tenant, action, and ownership or an explicit grant |
| Function and field | Restricted actions require the intended role. Sensitive response fields and writable fields have their own policy |
| Async and streaming | Subscription creation, event delivery, and queued actions each check the relevant policy |
| Downstream calls | Outbound destination policy and authentication are independent of untrusted request fields |
| Concurrent changes | The ordinary test suite records expected state transitions and protects against duplicate effects |

Record operation or component, expected behavior, observed artifact, coverage status, and owner. Use synthetic identities in shared references. See the [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).
