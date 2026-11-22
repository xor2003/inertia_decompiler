---
name: factory-select-method
description: Choose ordinary tests, model checking, deductive proof or TRIZ based on the specific engineering uncertainty and expected value.
---

# Route by unresolved question

State the question, current evidence, impact and cost limit. Use ordinary focused tests, profiling or reproduction when they resolve it. Do not prioritize advanced tools merely because a talk mentioned them.

- Input spaces with common laws: property/metamorphic testing with valid oracles.
- Interleavings and protocols: state model, possibly TLA+/TLC; state bounds, safety/liveness, fairness and code mapping.
- Stable algorithmic property: Lean or another suitable proof assistant/translation validator; inspect assumptions, completed proof, axioms and implementation correspondence.
- Measurable conflicting goals block a decision: use the self-contained [trade-off procedure](../../docs/METHODS.md#trade-off-experiments-triz-inspired). Generate alternatives and measure both goals; no separately installed skill is required.
- Repeated incidents: causal reproduction; throughput bottleneck: measurement/TOC; uncertain user value: product experiment.

Lean process improvement is distinct from Lean the proof assistant. Deliver method, rationale, cheapest useful experiment, evidence, stopping condition and limitations. Finite model checking is not unbounded proof; neither establishes unmodeled runtime behavior.

Load [METHODS](../../docs/METHODS.md) for details. Methods are optional, selected for value.
