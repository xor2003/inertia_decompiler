---
name: factory-evaluate-change
description: Evaluate a software candidate against trusted requirements and execution evidence; detect weakened checks and unsupported completion claims.
---

# Evaluate the artifact

Identify the stage: candidate, merge, release or observed rollout. Freeze the contract, baseline verifier and policy for this candidate. Proposals to change them require separate review.

Check source/build/config/dependency identity, verifier version, environment, commands, seed, counts and logs. Hashes detect mismatches, not trusted authorship. Production needs trusted receipts and isolation.

Inspect user-visible outcomes and actual state. Review removed tests, assertions, golden files, suppressions and thresholds against intentional requirements. Use independent oracles and bad/good controls, not agent agreement alone.

Return:
- Accepted for the named stage: every required obligation has relevant passing evidence and no known contradiction remains.
- Rejected: demonstrated contract violation or unexplained regression.
- Blocked: required evidence missing, stale, inconclusive, skipped, zero-discovery or unavailable.

Keep infrastructure errors distinct from code defects. Preserve all attempts; no retry-until-green. Bound repairs; never relax acceptance to fit budget. Acceptance is scoped, not a guarantee of no defects. Deployment needs configured authority and operational checks.

See [BLUEPRINT](../../docs/BLUEPRINT.md) for trust boundaries and [VALIDATION](../../docs/VALIDATION.md) for this package's demonstrated scope.
