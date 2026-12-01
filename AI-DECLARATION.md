---
version: "0.1.2"
level: auto
processes:
  design: copilot
  implementation: auto
  testing: auto
  documentation: auto
---

This format is based on [AI-DECLARATION.md](https://ai-declaration.md/en/0.1.2).

## Notes

- Written by Claude (Opus 5.5), an AI coding agent, in one unattended session from a brief. The design came from the owner's design notes and solution plan; the code, tests and documentation are Claude's. Nobody has reviewed the code.
- What checks exist: unit tests that sign real tokens with local issuers serving their keys over loopback HTTP and run them through the real verification and key fetch. They cover unknown and forged issuers (and that no key fetch goes to an unlisted one), audience, expiry, not-yet-valid and missing expiry, tampered signatures and payloads, `alg: none`, HMAC tokens keyed with the issuer's public key, header-embedded keys, key rotation and the 30-second refetch limit (with a mocked clock), failing and malformed key endpoints, every tenant-selection branch, malformed IDs, wrongly typed claims, and prototype-pollution keys in the tenants map and the tenant header.
- What doesn't: no human code review, no security audit, no fuzzing, no test against a real Auth0 tenant or its real tokens, and no test of the host or surfaces calling this package.
