---
name: factory-select-tests
description: Select verification from failure modes and existing evidence; produce a risk-to-check plan with oracles, environments and acceptance conditions.
---

# Select verification

Read the task, changed behavior, existing checks and actual boundaries. Do not infer quality from test names or counts. Daily testing is a schedule, not a technique.

For unfamiliar domains or incomplete risk inventories, scan the [engineering map](../../docs/ENGINEERING-MAP.md) before choosing checks. Include relevant performance/resource promises and failure recovery; leave unrelated techniques out.

1. List user-visible requirements and preserved behavior. Separate assumptions and unknowns. Trace risks through data, dependencies, concurrency, time, security, resources and delivery.
2. Find an existing check that can actually observe each failure, or select the least costly useful technique. Prefer ordinary behavioral and real-boundary checks; advanced methods require a specific unresolved risk.
3. Produce rows: requirement, failure, technique, oracle, environment/substitutions, executable command or implementation task, expected result, priority, cost, limitations. A short paragraph suffices for a trivial change. Distinguish planned from executed checks.
4. Ground important expected results in requirements, references, contracts or independent reasoning. Fake and real providers establish different things.
5. When building/changing an automatic evaluator, include known-defect, valid-implementation and missing/skipped/stale-evidence controls. For ordinary small changes, reuse the established verifier; do not build a new mutation or acceptance framework. Do not run every technique for every change.
6. Report uncovered risks and unavailable dependencies. Missing required evidence blocks that acceptance stage. A consultation without code/runtime can still provide conditional plans and implementation tasks; never invent commands or results. Re-plan if scope expands.

Read [VERIFICATION](../../docs/VERIFICATION.md) for the catalogue and select relevant [RECIPES](../../docs/RECIPES.md). For formal methods/TRIZ use [METHODS](../../docs/METHODS.md). Do not load the whole knowledge base by default.

The optional planner proposes checks from supplied facts; it does not verify them against source. Do not downgrade risk to avoid checks.
