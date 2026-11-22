# Select methods by the uncertainty they remove

The user specifically clarified that Lean, TLA+, and TRIZ should not receive priority just because they were mentioned. Start with ordinary executable verification and measurable problems.

| Problem | Useful method | Required artifact / evidence | Avoid or defer when |
|---|---|---|---|
| Wrong output with a known example | Reproduction and focused regression | Failing example before fix, passing after, preserved behavior | There is no agreed expected output |
| Many inputs share a mathematical/domain law | Property or metamorphic tests | Meaningful property, generator distribution, shrinking/replay, deliberately wrong control | The property just calls the implementation again |
| Concurrent protocol with retries, crashes, reordering | State model; TLA+ with TLC if justified | State/transition model, invariants, fairness assumptions, checked bounds, counterexample, implementation mapping | A simple local transaction solves the problem; state-space costs exceed current value |
| Precise algorithmic invariant needed over an unbounded domain | Lean or another suitable proof assistant | Formal specification, theorem, completed kernel check, allowed axioms, code correspondence | A proof of an unrelated model would leave the actual risk unchanged |
| Competing measurable goals block a design decision | Trade-off experiments; optionally TRIZ-inspired alternatives | Contradiction, constrained alternatives, falsifiable experiments measuring both goals | Straightforward bug, routine checks, or a known mathematical solution |
| Repeated defect with observed symptoms | Root-cause analysis | Reproduction, tested causal mechanism, regression, prevention | No reliable observations yet |
| CI throughput/cost bottleneck | Measurement, value-stream analysis or TOC | Time breakdown, bottleneck, experiment preserving detection | “More automation” is the only problem statement |
| Unclear user value | Product experiment / user research | Hypothesis, outcome measure, representative feedback | Correctness has already been specified |

## TLA+ correctly scoped

TLA+ describes behavior as states and transitions; TLC checks instantiated models. It is useful when a plausible bug depends on interleaving rather than a single input. Start with the smallest model that can represent the failure. Check type/state invariants, safety, and—where promised—liveness under explicit fairness and availability assumptions. A model without recovery transitions cannot establish recovery. A safety invariant alone cannot establish eventual delivery.

Record model/config hashes, tool version, complete-run status, state count, bounds, and excluded behaviors. A finite TLC exploration is not an unbounded theorem. State constraints, symmetry, omitted failures, or artificial fairness can remove the bug from the model. Introduce a deliberately broken transition and confirm a counterexample. Turn that trace into a concrete implementation test. Map abstract actions to transaction boundaries and runtime events. [Lamport](https://lamport.azurewebsites.net/tla/tla.html), [TLC options](https://tla.msr-inria.inria.fr/tlatoolbox/doc/model/tlc-options-page.html).

Industrial experience supports using formal models for difficult distributed-design questions, not imposing them on every change. [AWS experience report](https://lamport.azurewebsites.net/tla/formal-methods-amazon.pdf).

## Lean correctly scoped

Lean here is the proof assistant, not Lean process improvement. Useful targets include arithmetic, bounds, transformations, and algorithms whose exact specification is stable. A theorem can cover all values in its quantified domain; this says nothing about unmodeled I/O or a separately written implementation. Natural-number proofs need an explicit bridge to machine overflow and signedness. UI geometry proofs do not, by themselves, prove that the browser never flickers.

Pin Lean and dependency versions. Check the exact theorem and inspect its axioms (for example with `#print axioms`). Reject unfinished proofs using `sorry`/`admit` or `sorryAx`, and unexplained new axioms that assume the desired conclusion. Review trusted axioms and any use of native evaluation against project policy; compilation alone is insufficient. Prevent vacuous assumptions: exhibit valid inputs and a wrong implementation/property that the evaluator rejects. Keep tests of the actual runtime boundary. [Lean](https://lean-lang.org/), [axioms and computation](https://lean-lang.org/theorem_proving_in_lean4/Axioms-and-Computation/).

## Trade-off experiments (TRIZ-inspired)

Use this procedure when a concrete trade-off blocks progress. It is included here in full; no personal skill directory or external methodology package is needed. This is hypothesis generation, not a correctness proof or a validated optimization law.

1. Express the conflict with two observable measures: improving A currently worsens B. Record baseline, workload, constraints and hard invariants. Check profiling or causal evidence before accepting that the conflict is real.
2. Propose a few materially different changes. Consider separating work in time or by workload, isolating responsibilities, eliminating a costly requirement whose user value is unproven, or reusing an existing resource. These are prompts, not mandatory patterns.
3. Predict the effect on both measures and the mechanism. Choose the cheapest reversible experiment that can disprove the prediction. Freeze the required semantic and fault-detection obligations before measuring.
4. Run baseline and candidate on comparable inputs/environments, with repeated measurements where variance matters. Retain counterexamples and costs. Reject candidates that violate an invariant even if they improve the headline measure.
5. Adopt only a supported improvement; otherwise keep the baseline, revise the hypothesis, or stop at the agreed experiment budget. Record unresolved trade-offs rather than inventing certainty.

Factory example: “More verification detects more faults but delays feedback.” Measure detection on a fixed defect corpus and elapsed/cost distributions. Candidate interventions: run inexpensive discriminating checks first; move pure invariants into types; parallelize independent checks; cache only with complete dependency/environment keys. Accept an intervention only if it preserves required detection and improves the targeted cost. Early failure can save work; early success cannot skip remaining required evidence. A smaller test count is not itself improvement.

For a known slow check, first profile it. TRIZ-inspired prompts are useful if alternatives remain blocked by a real contradiction; they add little to an obvious repair. Choose one primary question for a problem-solving cycle while retaining complementary tests and proofs required by the project.

## The talk's actual status

The conference transcript describes model checking of multi-device notifications, Lean algorithm work, and experimentation with these techniques. It is machine-generated (including “TA plus”), not an audited technical specification. Treat reported outcomes as the speaker's account. We have not inspected their proofs or reproduced their production result. [Conference source](https://ai.engineer/code/2026/talks/lauren-tan).
