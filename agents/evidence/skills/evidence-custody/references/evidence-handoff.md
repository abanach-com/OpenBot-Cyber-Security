# Evidence handoff checklist

- Include the finding ID, artifact digest, stable record locator, time, direction, and a description of the transformation.
- Check every exported field for authentication headers, cookies, credentials, query secrets, private identifiers, and information visible only to an authorized operator.
- Preserve the original digest and compute a new digest for the derivative. Never imply that a redacted excerpt is byte-identical to the original.
- Check quotes against the exact record and location. A matching string elsewhere in the archive does not support the claim.
- Use evidence states of accepted, mismatched, unavailable, or withheld. Document redaction separately from the evidence state.
