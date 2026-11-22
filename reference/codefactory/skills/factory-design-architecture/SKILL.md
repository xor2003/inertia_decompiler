---
name: factory-design-architecture
description: Choose or review architecture from quality attributes, invariants and boundaries; compare minimal alternatives and make decisions enforceable.
---

# Design for verifiable behavior

Identify the user scenario and constraint before naming a pattern. Read project instructions and trace a use case including errors, concurrency, storage and external effects. Without source, label assumptions. Use the installed codebase-memory skill for structural exploration when available, following its coverage checks.

Compare the existing/simple design with a small alternative. Determine rule/data ownership, transaction boundaries, dependency direction, recovery, compatibility, trust and resource limits. Modules are not services; separate repository transactions do not create atomicity across a use case.

Prefer the least complex design satisfying constraints. Ports, DDD, microservices, event sourcing and CQRS are conditional choices. Outbox requires consumer idempotency and recovery; it is not an unrestricted exactly-once guarantee. Preserve intentional semantic differences rather than mechanically deduplicating.

For a consequential design choice, deliver an ADR: problem, evidence, constraints, alternatives, decision, consequences, migration/reversal, acceptance checks and revisit trigger. For a trivial local change, a short decision to retain the structure is enough; do not create a standalone ADR. Encode useful rules in types, schemas, constraints and dependency checks. Confirm new enforcement rejects a known violation.

Read [ARCHITECTURE](../../docs/ARCHITECTURE.md). For a measurable blocked trade-off route to the existing TRIZ skill through [METHODS](../../docs/METHODS.md). TRIZ generates hypotheses, not proof. Respect planning-only scope.
