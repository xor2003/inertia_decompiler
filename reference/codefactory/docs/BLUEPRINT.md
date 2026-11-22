# Factory design

## Claim and evidence

This is a proposed operating design with a bounded local demonstration. It does not establish that arbitrary software can be produced reliably without human judgment. “Proved” must name a claim, assumptions, evaluator, and observation; a document or a persuasive agent report is not enough.

| Evidence class | What it supports | What it does not establish |
|---|---|---|
| Tool documentation | A technique/tool's documented semantics | Effectiveness in this repository |
| Practitioner report | What its authors say happened in their setting | Independent replication or general causal benefit |
| Local executable experiment | Behavior of tested artifacts and cases | General defect escape probability |
| Formal proof/model check | Stated properties under explicit assumptions/bounds | Correct requirements or automatic correspondence with deployed code |
| Real repository pilot | Performance on recorded tasks in that environment | Reliability on unrepresented tasks |

## Priorities

1. Write observable acceptance criteria and reproduce important behavior. Make the application easy to start, reset, drive, and inspect.
2. Make common wrong implementations difficult: useful types, database constraints, ownership, small APIs, bounded operations, and deterministic build configuration.
3. Keep fast checks close to changes. Test real storage, serialization, process, and service boundaries where substitutes cannot expose the relevant failure.
4. Test the evaluator with known defects and valid alternatives. Retain regressions and failures. Add property testing or targeted mutation where examples leave important uncertainty.
5. Introduce release observation, rollback, and targeted advanced verification as demonstrated needs arise.

This ordering is a project proposal, not a universal theorem. The source assessment in [SOURCES](SOURCES.md) explains its foundations and limits. The first work should reduce uncertainty about correctness, rather than select a fashionable orchestrator.

## Workflow and outputs

```mermaid
flowchart TD
    A[Task and existing behavior] --> B[Requirements, risk facts, acceptance criteria]
    B --> C[Architecture decision and verification plan]
    C --> D[Bounded implementation workspace]
    D --> E[Trusted evaluation runner]
    E --> F{Evidence sufficient?}
    F -->|Failure and budget remains| D
    F -->|Missing evidence or exhausted budget| G[Blocked or rejected with reason]
    F -->|Required checks pass| H[Candidate accepted for configured stage]
    H --> I[Authorized rollout and observation]
    I --> J[Defect and cost feedback]
    J --> B
```

An accepted development candidate is not a production release. A complete decision records the stage: local candidate, merge, release, or observed rollout.

| Artifact | Required content |
|---|---|
| Task contract | User outcomes, preserved behavior, excluded scope, concrete examples, ambiguous requirements |
| Risk inventory | Failure, impact, triggering conditions, affected boundary, evidence for each fact, unknowns |
| Verification plan | Requirement → failure → technique → oracle → environment → command → pass criterion → limitations |
| Architecture decision | Actual constraint, smallest alternative, chosen ownership/transaction boundaries, enforcement, reversal cost |
| Evaluation receipt | Exact source/artifact hash, verifier/policy identity, environment, command, result counts, seed, logs, resource/time use |
| Acceptance decision | Required obligations, evidence references, failures, missing evidence, stage, remaining limitations |
| Improvement record | Escaped failure, reproduction, mechanism, proposed enforcement, negative and positive controls, measured cost |

Unknown requirements must be resolved before dependent implementation; independent work can continue. Risk classification is itself an evaluated activity. An implementer cannot declare a schema change “documentation only” and thereby remove its migration checks.

## Trust boundary

Separate **proposal authority** from **acceptance authority**. An agent may propose changes to tests, policy, or contracts, but cannot make that proposal the trusted evaluator for its own pending patch. Keep the baseline verifier, selected holdout scenarios, runner, and admission policy outside the candidate's writable environment. Evaluate changes to those assets as separate changes.

Use the same build artifact through evaluation and release. Bind receipts to source, dependencies, build flags, environment, and evaluator version. A hash detects mismatches; it does not authenticate the author of a report. Production receipts require trusted CI identity, protected storage, and artifact provenance. Re-run affected acceptance after rebases or configuration changes.

A fresh agent is useful for finding misunderstandings, but agreement between two agents is not an independent correctness oracle. Prefer requirements, external contracts, reference implementations, real system state, or mathematics. Keep known defects distinct from compatibility behavior.

Candidate execution needs an actual sandbox for untrusted code: restricted filesystem, no ambient credentials, controlled egress, CPU/memory/process/output/time bounds. The local prototype is a cooperative demonstration and does not implement this security boundary.

## Gate rules

- Reject demonstrated violated requirements and unexplained regressions.
- Block missing, stale, mismatched, skipped, zero-discovery, or inconclusive required evidence. Report the exact reason. An unavailable tool is not evidence against the code, but it cannot satisfy an obligation.
- Keep test failure, infrastructure error, timeout, nondeterminism, and “not applicable” distinct. Applicability exceptions need reasons and review appropriate to their consequence.
- Do not accept assertion weakening, removed tests, changed golden files, suppressed analyzer results, or relaxed thresholds merely because CI becomes green. Review intended behavioral changes against the contract.
- Use real controls: a known-good implementation must pass; a plausible wrong implementation must fail for the intended reason. A crashing mutant does not prove detection of its intended semantic defect.
- Bound repair attempts and budgets before running. Retry infrastructure only with a recorded cause; preserve every attempt. Never keep retrying a flaky check until it passes.
- Prevent an LLM narrative score from overriding deterministic evidence of a violated invariant. Subjective UX evaluation needs a calibrated rubric and suitable human/user evidence.

## Production checks

The screenshot mixes tests, analysis, deployment mechanisms, and observation. These are complementary, not a fixed chronological partition. Integration, load, and security tests can run before deployment; monitoring starts with deployment and continues afterward.

A rollout plan must specify the representative cohort, user-facing and system guardrails, observation duration or event volume, control comparison, abort decision, rollback/roll-forward action, and who or what may invoke it. Low traffic can make a clean canary inconclusive. Feature flags create configuration combinations and cleanup obligations. Traffic duplication requires suppression or isolation of effects. Production experiments require pre-existing authorization and a bounded impact; ordinary coding authorization does not supply it.

## Adoption and measurement

1. Choose task strata: business-rule changes, persistence/concurrency, API compatibility, UI, performance, and build/configuration. Include easy valid changes so the filter cannot win by rejecting everything.
2. Freeze a baseline and acceptance corpus before comparing approaches. Add held-out historical defects and independently authored cases. Separate tuning tasks from evaluation tasks; rotate a disclosed holdout into regressions after use.
3. Compare the same tasks under the old workflow and proposed workflow. Report differences in tools, model, budget, and environment. Counterbalance order or use matched assignments when possible.
4. Record correct acceptance, incorrect acceptance, correct rejection, incorrect rejection, and inconclusive outcomes separately. The denominator is tasks in each stratum, not generated test count. Keep all attempts and distributions of cost and elapsed time.
5. Record end-to-end labor, including specification, review, repair, and incident work. Track escaped defect severity and later observation windows; PR count and revert rate are incomplete quality proxies.
6. Set risk-specific acceptance thresholds **before** the pilot. Require a sample large and diverse enough for the intended claim, and report uncertainty. Zero misses in a tiny convenience sample cannot justify a general reliability claim.
7. Grant automation narrowly by task class after evidence supports it. Expand only with further evidence; revoke or narrow it on drift, recurring escapes, or broken verification.

Suggested first pilot: a small collection of real historical changes from a repository the user chooses later. No real target repository is implied by this research task. The synthetic demonstration is a preliminary check of mechanisms only.

## Implementation roadmap

| Stage | Concrete completion evidence |
|---|---|
| Research and skills (this package) | Cited sources, explicit applicability, usable skills, local checks and independent behavioral trials |
| Repository adapter | Real build/test commands, reliable reset, dependency inventory, acceptance contract, protected verifier |
| Advisory pilot | Held-out tasks, baseline comparison, logs and measured false acceptance/rejection |
| Automatic candidate acceptance | CI identity, immutable artifacts, tamper-resistant evidence, policy enforcement, repair budgets |
| Automatic release for selected classes | Representative rollout, tested recovery, operational guardrails and explicit release authority |

No later stage is established merely by completing the preceding document or demo.
