# Apply the guide to a task

This is a general software-engineering guide, not a monitoring or decompiler framework. The examples illustrate different risk profiles. It covers high/medium-value practices across requirements, architecture, implementation, verification, delivery, operations and feedback; it does not claim to enumerate every specialized technique in software engineering.

## A short working loop

Use the [engineering map](ENGINEERING-MAP.md) to find missing concerns; it is a routing aid, not a mandatory test suite. The [practitioner ideas](PRACTITIONER-IDEAS.md) explain selected agent-workflow advice and its limits. Neither needs to be read in full for every task.

1. **Understand:** identify the user outcome, contracts, constraints, unknowns and preserved behavior. For uncertainty about user value, use product discovery; for an explicit defect, reproduce it.
2. **Design:** identify owners, invariants, effect boundaries and the simplest viable architecture. Use an ADR only when the decision merits one.
3. **Select evidence:** map failures to existing checks; add checks only for material gaps. Use the [32-practice catalogue](VERIFICATION.md).
4. **Build and verify:** use the relevant [recipe](RECIPES.md) and [test design rules](TEST-DESIGN.md). Keep expected behavior independent of the implementation.
5. **Accept:** inspect final artifacts and evidence against a trusted contract. Separate rejected behavior from missing evidence.
6. **Operate and improve:** observe user impact, rehearse recovery and convert escaped failures into stronger enforcement.

## Ready-to-use request

```text
Use skills/factory-develop/SKILL.md to complete this development task.
Run the full requirements/design/implementation/test/repair/acceptance cycle,
including appropriate before/after performance evidence.
Use skills/factory-select-tests/SKILL.md for this change.
Read the task, diff, contracts and existing checks.
Produce a risk-to-check matrix with:
requirement, failure, existing coverage, missing technique, priority,
independent oracle, environment, command/task, pass condition, and limits.
Use High/Medium practices only when their trigger applies.
Do not equate test quantity, AI agreement, or coverage with correctness.
Then use factory-write-tests for the approved implementation scope and
factory-evaluate-change to report accepted/rejected/blocked evidence.
```

For architecture use `skills/factory-design-architecture/SKILL.md`; for a genuinely difficult method choice use `factory-select-method`; for an escaped defect use `factory-improve`.

## Quick gap inventory

| Question | If the answer is unclear, start here |
|---|---|
| What tells us the result is correct? | R1, TEST-DESIGN |
| Could tests and implementation share the same mistake? | R1, V07/V08/V11 |
| Are semantics preserved across transformation or refactoring? | R2 |
| Does the shipped tool work under real process conditions? | R3, R10 |
| What happens on a retry, race or lost response? | R4 |
| Can old/new data and clients coexist? | R5 |
| Does the system fail safely and recover under demand? | R6, R12 |
| Are telemetry and alerts themselves correct? | R7, R8 |
| Is the UI usable in non-happy states? | R9 |
| Are important combinations and build artifacts tested? | R10 |
| Can an actor cross a trust/tenant boundary? | R11 |
| Is architecture enforced beyond documentation? | R13 |
| We already have many checks; what is missing? | R14 |

## Prioritization beyond a checklist

Consider consequence, plausibility, current evidence gap, detection power, setup/runtime cost and maintenance. High impact with weak existing evidence comes first. Avoid pretending these subjective inputs yield a scientifically precise numeric score. Mark **H conditional** when a technique is vital for one risk but irrelevant elsewhere; mark **M** when a narrower use or higher setup cost warrants a trigger.

Low-value defaults deliberately excluded: universal coverage percentages; a mandatory test pyramid ratio; microservices or DDD everywhere; proofs for every function; giant instructions repeating generic advice; AI-review consensus as the only gate; uncontrolled production chaos; more test generation without an oracle. A particular technique may become valuable when a specific requirement supplies the missing reason.

## Knowledge maintenance

For a new recommendation record source, evidence class, scope, rating rationale, trigger, procedure, pass condition, limits and last review. Refresh version-sensitive tool instructions when adopting them. Promote local advice only after positive and negative controls; retire checks that are redundant or unreliable with documented replacement evidence. Do not delete hard tests because they reveal inconvenient defects.
