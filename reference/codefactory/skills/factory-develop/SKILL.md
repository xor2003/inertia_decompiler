---
name: factory-develop
description: Run a software task through the full agent development cycle, from requirements and architecture to implementation, defect repair, appropriate functional and performance tests, and evidence-based acceptance.
---

# Complete a development task

Own the outcome, not just generation or review. Use the existing project's conventions, commands and authorization. These supporting skills are procedures, not evidence of success.

Use the [engineering map](../../docs/ENGINEERING-MAP.md) to catch relevant concerns across requirements, design, data, security, performance, delivery and maintenance. Open only the detailed procedures triggered by the task. All required references live in this checkout; no external skill installation is needed.

1. **Establish the contract.** Read project instructions, actual task/diff and relevant code. State user-visible outcomes, preserved behavior, scope, unknowns and acceptance stage. Inspect the working tree and preserve others' changes. Resolve consequential ambiguity while continuing independent work.
2. **Establish a baseline.** Reproduce the relevant existing behavior and failures. Record source/config/dependency identity and existing checks. When timing, memory, throughput or responsiveness is material, measure a representative baseline before editing. Distinguish cold/warm caches and input sizes. A documentation/label edit need not acquire a benchmark suite.
3. **Choose the design and evidence.** Use factory-design-architecture for consequential design decisions and factory-select-tests for risk-driven verification. Prefer existing suitable checks. For each material gap, define an independent oracle, real boundary, pass condition and a focused test to add. Select advanced methods only for an unresolved risk that justifies them.
4. **Implement a small coherent slice.** Put behavior in its owning layer; make invalid states or invalid dependencies harder to express. Add meaningful checks alongside the implementation. For a defect, show the regression fails before the fix for the intended reason. Do not satisfy a check by deleting live behavior, rewriting the expected result, weakening a proof or raising its budget.
5. **Run, inspect, repair.** Use factory-write-tests. Exercise the actual shipped interface and real relevant dependencies. Classify failures as code, requirement, oracle, environment or missing evidence; fix the owning cause and re-run affected checks. Preserve every attempt. Bound retries/cost; if blocked, report the exact remaining condition instead of declaring success.
6. **Verify performance where applicable.** Use comparable inputs/builds/environment/workers and independent runs. Record latency distributions, throughput, peak memory/resource growth, timeouts, and completed useful work as appropriate. Include correctness/coverage in the comparison: faster refusal, dropped work or weaker checks is not a speedup. Diagnose with profiling; confirm the result without intrusive instrumentation. Check overload/recovery for services and adversarial input complexity for tools when relevant.
7. **Evaluate the final artifact.** Use factory-evaluate-change against the trusted contract and final source/build identity. Run required repository gates; do not broaden repeatedly after they pass without a reason. Review the diff for scope, removed checks and new assumptions. Missing required checks cannot be accepted.
8. **Deliver and observe.** Produce the implementation, tests, performance evidence when applicable, and a concise account of changed/preserved behavior and remaining limits. Commit/push/release when authorized, verifying remote artifact identity and the applicable rollout checks. Do not equate merge with production success. Use factory-improve to turn recurring failures into durable enforcement.

For a small task, this cycle can be a short patch and a focused check. For a substantial change, keep a durable task contract and risk-to-evidence matrix. Delegate only when user/project instructions authorize it and ownership is disjoint; independently inspect delivered evidence.

Read [the lifecycle](../../docs/LIFECYCLE.md), [test selection](../../docs/VERIFICATION.md), or the relevant [recipe](../../docs/RECIPES.md) as needed. The local planner is only a proposal helper; this skill supplies the actual inspect/implement/verify/repair workflow.
