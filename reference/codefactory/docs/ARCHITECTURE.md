# Architecture selection and enforcement

Architecture is a way to constrain change and failure. Select it from use cases, quality attributes, data ownership and operational constraints. A pattern name is not an acceptance criterion.

## High-value design procedure

1. State the scenario: stimulus, environment, affected element, expected response, measurable bound. Example: “During dependency outage, ingestion remains bounded, reports rejected work, and recovers without duplicating accepted events.” Ask for missing thresholds instead of inventing production SLOs.
2. Identify invariants, owners, transactions, trust boundaries and reasons for change. Trace one real use case including failure and recovery.
3. Compare the current/simple design with the smallest alternative that addresses the constraint. Include operational cost, migration cost, observability and reversibility.
4. For a consequential choice, write an ADR: context, constraints, alternatives, decision, consequences, falsifying evidence, verification and revisit trigger. A trivial change needs only a short rationale for retaining the existing structure.
5. Encode durable decisions with types, schemas, constraints, APIs and dependency checks. Test failure behavior across runtime boundaries.
6. Revisit using evidence of changed needs. Do not rewrite a working system merely to match a pattern catalogue.

## Retained patterns and practices

H means high value under the stated trigger; M means conditional value. These are this guide's judgments.

| Priority / choice | Use when | Implement and verify | Cost / avoid when |
|---|---|---|---|
| H: explicit modules and ownership | Different rules change independently | Put each rule and data owner in one module; expose a small API; forbid bypasses with conformance checks | Arbitrary folder layers can disguise shared state |
| H: simple in-process application / modular monolith | One deployment meets the constraints | Keep module boundaries explicit, transactions local and packaging simple; measure actual scaling limits | Do not force it when isolation or independent deployment is a real requirement |
| H: functional core with effectful boundary | Pure rules are obscured by I/O | Separate transformations from orchestration where useful; unit/property-test rules and integration-test effects | Avoid abstractions that duplicate framework machinery without benefit |
| H: ports and adapters | Rules need stable boundaries around changing external mechanisms | Define behavior, errors, consistency and lifecycle in ports; verify each real adapter against the contract | An interface per function adds cost without a meaningful seam |
| H: invariants in types/schema | Invalid states or races recur | Validate construction; use explicit result/state types; enforce DB uniqueness/check/foreign-key rules as appropriate | Types do not enforce every runtime or cross-system guarantee |
| H: transactions and idempotency | Multiple writes must succeed together; effects may be retried | Define atomic boundary and idempotency scope/key/payload/retention; test conflicts, lost replies, concurrency and restart | “Exactly once” without a defined boundary is not a guarantee |
| H: deadlines and bounded work | Calls, queues or input sizes can grow without limit | Propagate deadlines; bound queue, retry and concurrency; expose rejection/cancellation behavior; test overload and recovery | Retrying every error can amplify an outage |
| H: separation of trust/tenancy | Different actors must not share authority/data | Authorize at real access boundaries, scope storage/cache/query keys, test cross-tenant denial and admin paths | Frontend hiding is not enforcement |
| H: architecture fitness checks | Dependencies and ownership must remain stable | Encode forbidden imports/cycles/access and test negative fixtures; review exemptions | Import checks do not prove transaction consistency |
| M: rich domain model / DDD | Complex invariants and distinct business language | Define glossary, aggregates and bounded contexts from consistency needs; verify competing transitions | Simple CRUD may need none of the tactical machinery |
| M: outbox/inbox | A DB change and message intent must survive partial failure | Commit intent with local state; deliver/retry; deduplicate consumer effects; test crash windows and ordering | Outbox does not alone guarantee exactly-once external effects |
| M: saga/workflow orchestration | A business transaction must span independent owners | Define state, compensations, retries, irreversibility and recovery; test partial/duplicate/out-of-order outcomes | Compensation may not undo external reality; prefer local atomicity when feasible |
| M: event-driven design | Asynchrony and decoupled processing meet a real need | Define event semantics, versioning, ordering, idempotency, lag and replay; test broker and consumer boundaries | Hidden temporal coupling and operability costs |
| M: CQRS | Read and write models have materially different needs | Keep source of truth explicit, define projection lag/rebuild and consistency; test stale reads and recovery | A second model is extra synchronization work |
| M: event sourcing | Audit/replay/time history is a core requirement | Version immutable events, test evolution/replay/projection rebuild, define retention and correction | Difficult schema evolution and erasure; not default logging |
| M: microservices | Independent scaling, isolation, release or team ownership warrants distribution | Define service/data ownership, compatibility, deadlines, consistency and operational readiness before splitting | Network partitions and cross-service invariants increase test burden |
| M: caching/materialized views | Measured performance bottleneck | Define freshness/invalidation, key scoping, stampede controls and fallback; test stale/expired/concurrent paths | Hidden semantics and cross-tenant leakage |
| M: plugins/pipelines | CLI/compiler/tooling has stable extension or stage boundaries | Define IR/input/output invariants and versioning, cancellation and resource ownership; validate each pass and whole pipeline | An intermediate representation can silently lose semantics |
| M: state machines | UI/protocol/workflow has meaningful forbidden transitions | Define states/events/guards/effects; exercise sequences and recovery; model-check if interleaving risk justifies it | A diagram without enforcement is documentation only |
| M: strangler / incremental replacement | Existing behavior must survive migration | Move one boundary at a time, compare outputs, retain rollback, verify mixed old/new paths | Dual operation can duplicate writes or drift |

## Preventing agent-generated structural debt

Before adding abstractions, require a concrete reason for variation or ownership. Before deleting “duplication,” confirm the rules have the same meaning and change together. Before caching, measure and state freshness. Before distributing, price the failure modes. Before adding a dependency, inspect its maintenance, license, transitive footprint, version and supported environment for the actual use.

Good agent affordances: documented feature/use-case map, examples that follow current patterns, reliable local startup/reset, standard commands, typed outputs, clear errors, and small interfaces with guarantees. Clean up obsolete exemplars when replacing a pattern, otherwise agents will copy them.

## Architecture review checklist

- What invariant is enforced, and by which owner?
- What happens halfway through failure, retry, cancellation, or concurrent work?
- Which dependencies are source-level, runtime, and deployment boundaries?
- What changed about latency, capacity, availability, data durability, security and operability?
- What is the simplest viable alternative and evidence against it?
- Which rule is mechanically enforced, and which still needs judgment?
- What is the migration/recovery plan and an executable acceptance condition?

The local Stringconcat architecture/domain skills already cover transaction scope and avoiding unnecessary patterns. This guide extends them into a common factory workflow. Primary pattern references: [ports and adapters](https://alistair.cockburn.us/hexagonal-architecture/), [monolith-first trade-offs](https://martinfowler.com/bliki/MonolithFirst.html), [transactional outbox](https://docs.aws.amazon.com/prescriptive-guidance/latest/cloud-design-patterns/transactional-outbox.html), [architecture constraints](https://www.archunit.org/userguide/html/000_Index.html). Consult their actual scope rather than treating a pattern as universally preferred.

Further primary guidance: [CQRS](https://learn.microsoft.com/en-us/azure/architecture/patterns/cqrs), [event sourcing](https://learn.microsoft.com/en-us/azure/architecture/patterns/event-sourcing), [saga orchestration](https://docs.aws.amazon.com/prescriptive-guidance/latest/cloud-design-patterns/saga-orchestration.html), [deadlines](https://grpc.io/docs/guides/deadlines/), [overload handling](https://sre.google/sre-book/handling-overload/). These describe mechanisms and trade-offs; the guide's priority assignments remain contextual judgments.
