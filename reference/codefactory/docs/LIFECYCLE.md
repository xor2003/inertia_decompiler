# Full development cycle on agents

The primary use of this package is an agent completing software work: understand → design → implement → test → repair → accept → deliver → observe. Reviews and testing catalogues support that cycle. They do not complete it by themselves.

Invoke [factory-develop](../skills/factory-develop/SKILL.md) for end-to-end implementation. Its supporting skills address selection, test construction, architecture, acceptance, special methods and improvement.

## Evidence at each transition

| Transition | The agent must produce | If the evidence fails |
|---|---|---|
| Task → design | Observable outcomes, invariants, constraints and known unknowns | Resolve the missing contract; continue independent work |
| Design → implementation | Smallest viable design, ownership, risks and verification plan | Simplify or test the disputed design assumption |
| Implementation → candidate | Actual code and relevant checks, including missing regressions | Diagnose the failure and change the owning layer |
| Candidate → accepted change | Final-artifact functional, compatibility and relevant performance evidence | Repair; retain refusals/missing evidence; do not lower the bar |
| Accepted change → delivered artifact | Authorized publication/release, verified identity and install/runtime checks | Fix packaging or stop the release stage |
| Delivery → operational confidence | Relevant user/system guardrails, recovery and observation | Abort/recover under the agreed policy, then capture a regression |
| Failure → process improvement | Reproducer, causal gap, enforced prevention and measured cost | Reject unhelpful extra rules; reassess the mechanism |

The implementation agent can write tests, but the acceptance basis must not be whatever makes its current patch pass. Expected behavior comes from requirements, reference behavior, independent models or real system state. Proposed changes to acceptance requirements are reviewed separately.

## Performance is part of correctness when promised

When the task changes a hot path, algorithm, memory representation, query, scheduling, cache or concurrency, explicitly consider performance verification. Select the metrics that represent useful completed work:

- Tools and compilers: latency per representative file/function, total corpus time, peak memory, timeout/refusal count, validated outputs, cache state and input complexity.
- Services: offered/completed/rejected demand, latency distribution, errors, resource/queue bounds, saturation and recovery.
- UI: relevant interaction/render latency, long tasks, memory growth and behavior on realistic device/data/browser conditions.
- Test infrastructure: elapsed feedback time and resource use **with the same defect detection and accepted domain**.

Freeze the comparison conditions: machine contention, build/configuration, dependencies, inputs, worker count, warmup and cache state. Keep raw measurements and explain variance; repeat enough to distinguish the proposed effect from observed noise. Do not assert a percentage gain from incomparable runs or impose a universal number of repetitions. Predeclare task-specific regression thresholds or report a measured difference without claiming acceptance when thresholds are unresolved.

For an optimization claim, compare before and after and verify unchanged semantics. For a correctness repair, measure whether the additional verification has a material cost when it affects common execution. Profiling is diagnostic; wrappers may alter identity-sensitive caches/proof paths. Confirm on an ordinary uninstrumented run.

## Repair loop discipline

Make the smallest causal repair, then rerun the failing case and relevant preserved behavior. Reconsider the diagnosis after repeated non-progress. Keep tests and test expectations stable unless evidence shows the oracle itself was wrong; document that distinction. Never convert incomplete proof, timeout or unexecuted work into success.

The initial package demonstrates bounded verification mechanisms and skill behavior. Applying this cycle to real repositories requires their actual build/runtime environment and acceptance criteria. No daemon, background agent service or automatic deployment platform is implemented by these Markdown skills.
