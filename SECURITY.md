# Security

Only the latest release gets fixes.

**Found a vulnerability?** Please don't put the details in a public issue. Open an issue that only asks for a private
contact, and I'll answer there.

What counts most here:

- the gateway accepting a key exchange that its configuration doesn't allow, or letting a blocked path through
- the scanner or monitor saying "protected" about something that isn't
- code or text in a scanned project that changes a finding, or a fix that touches the original project

**Checking a release:** the binaries are built by a public workflow, which signs a statement about where they came from.

```bash
gh attestation verify pqgate-linux-amd64 --repo PerumallaSG2/pqc-readiness-agents
```

This is a personal project. It had no outside audit, and its cryptography is Go's standard library, not a build
certified under FIPS 140-3.
