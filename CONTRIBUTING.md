# Contributing to @codewrks/release-diff

Thank you for your interest in contributing to **@codewrks/release-diff**, published by **CODEWRKS Technologies** and maintained by **Luke Mawdsley trading as CODEWRKS Technologies**.

## Scope & Issue-First Policy
- This repository is intentionally small, deterministic, and security-focused. Please open an issue before submitting new features to confirm they align with the project's scope and non-goals.
- Bug fixes, security hardening, documentation improvements, and test additions are always welcome.

## Inbound = Outbound Licensing
By submitting a pull request or patch, you agree that your contribution is licensed under the **Apache License, Version 2.0** (see [`LICENSE`](./LICENSE)).

## Pull Request Checklist
1. Keep changes small, focused, and free of third-party runtime dependencies.
2. Never extract untrusted archive entries to the host filesystem during inspection.
3. Add or update automated tests covering your change.
4. Ensure `npm test`, `npm run check:self`, and `npm run check:pack` pass locally.
