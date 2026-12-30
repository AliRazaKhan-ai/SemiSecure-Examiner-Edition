# Security and responsible disclosure

This is an educational, local, single-operator prototype. Keep the API and dashboard on loopback. Never expose this prototype to the public internet. The exam filter changes the view and cannot protect private data from another user with access to the service.

## Report a concern

Contact the maintainer privately through the repository's private vulnerability reporting feature if enabled, or through an agreed private institutional channel. Provide affected paths and versions, impact, and minimal redacted reproduction details. Never place secrets, identities or live evidence in a public issue.

## Before sharing

1. Work from a fresh source copy, separate from all runtime data. Keep private keys, MSPs, CA material and signer credentials out of Git and Docker build contexts.
2. Generate new development secrets for each lab. Separate enrollment, attestation and signing roles. Treat every publicly documented demonstration key as compromised for real use.
3. Review file contents, generated inputs, staged diffs, workflow output and history. Ignore rules cannot protect already tracked files. Do not publish a working tree after running the lab.
4. Verify model provenance before loading serialized artifacts. Keep local training products, digital twins, hardware traces, SBOMs, journals and recovery records private.
5. If a real credential has been exposed, revoke or rotate it with the system owner. Review prior history, mirrors and artifacts before deciding whether coordinated removal is necessary.

## Production gaps

Physical measurements, independent model validation, authenticated multi-user access, managed identities, production ledger governance, availability, disaster recovery and qualified compliance review require separate evidence. This release makes no claim of production authorization.

