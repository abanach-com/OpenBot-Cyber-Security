# Third-party intake

Record the owner, upstream repository and release, license, expected digest or signature, and original acquisition context. Review a supplied local copy as data. Compare it with the requested revision and inspect installation hooks, dependencies, subprocess launch, unexpected network access, and access to local credentials. Prefer file lists and bounded static inspection for archives.

An unrecognized or missing digest, ambiguous dependency source, unexpected execution hook, or unexplained network activity requires an explicit intake disposition. Document the specific source location and evidence. Share a digest and a sanitized summary with the approver. A matching hash establishes identity and does not establish safety.
