# Research ledger

Reviewed 2026-11-15. URLs were accessed during this session. Summaries below are our short assessments; the source pages are not mirrored. Ratings in the guide are a synthesis, not ratings published by these authors. Tool/version details must be rechecked when adopting them.

## Evidence classes

- **D — primary documentation/specification:** strong for what a tool or method defines; not a comparative effectiveness study.
- **R — research with an explicit evaluation:** supports the reported task/data/tool setting; examine validity and generalization limits.
- **P — firsthand practice report:** useful implementation experience, usually without independent replication or causal controls.
- **L — local material inspected:** context and reusable guidance, with its own validation limits.
- **E — executable local experiment:** see VALIDATION; proves only the tested claim under its stated conditions.

## Foundations, agent workflows and measurement

| Source | Class | Useful finding and limit |
|---|---|---|
| [Lauren Tan, All Code Is Slop](https://ai.engineer/code/2026/talks/lauren-tan) | P | Move repeated mistakes into constraints and examine verification artifacts. Machine-generated transcript and self-reported team outcomes; underlying production code/proofs not inspected. |
| [OpenAI, Harness engineering](https://openai.com/index/harness-engineering/) | P | Describes repository knowledge, executable architectural rules and agent-accessible runtime feedback. Internal experience; reported speed/throughput is not a general effect estimate. |
| [StrongDM Software Factory](https://factory.strongdm.ai/) | P | Describes external scenarios and service twins as evaluation infrastructure. Holdouts can limit overfitting; simulated services still require fidelity checks. Spending or zero human review is not a success criterion here. |
| [Anthropic, Demystifying evals](https://www.anthropic.com/research/demystifying-evals-for-ai-agents) | P | Distinguishes task, trial, grader, trace and actual outcome. Use multiple evidence types and inspect the environment. Model graders need calibration. |
| [OpenAI, SWE-bench Verified limitations](https://openai.com/index/why-we-no-longer-evaluate-swe-bench-verified/) | R/P | Benchmark auditing identifies overconstrained/underspecified tasks and contamination. A benchmark pass rate needs scrutiny of the grader and data. |
| [METR, early-2025 developer experiment](https://metr.org/blog/2025-07-10-early-2025-ai-experienced-os-dev-study/) | R | Randomized study found slower work with AI in its experienced-maintainer setting. This is dated, context-bound evidence, not a forecast about current tools. |
| [METR, February 2026 update](https://metr.org/blog/2026-02-24-uplift-update/) | R | Authors report selection effects making their newer productivity signal unreliable. Keep full-cycle measurement and uncertainty instead of extrapolating the older effect. |

## Testing and analysis

| Source | Class | Useful finding and limit |
|---|---|---|
| [Toby Clemson, Microservice testing](https://martinfowler.com/articles/microservice-testing/) | P | Distinguishes units, components, integrations, contracts and end-to-end paths; distribution introduces boundaries. Does not prescribe universal suite percentages. |
| [Pact documentation](https://docs.pact.io/) | D | Contracts check agreed interactions across applications. A locally invented stub alone does not establish provider compatibility. |
| [Hypothesis stateful testing](https://hypothesis.readthedocs.io/en/latest/stateful.html) | D | Generates action sequences as well as data; supports modeling stateful behaviors. Quality still depends on the model, invariants and generated operations. |
| [LLVM libFuzzer](https://llvm.org/docs/LibFuzzer.html) | D | Coverage-guided fuzzing harness and corpus mechanics. Pair fuzzing with semantic oracles and resource limits, not only crash detection. |
| [Stryker mutation states](https://stryker-mutator.io/docs/mutation-testing-elements/mutant-states-and-metrics/) | D | Distinguishes killed, surviving, uncovered and error outcomes. Equivalent/invalid mutants need interpretation; our demo reports semantic rejection separately from infrastructure errors. |
| [AddressSanitizer](https://clang.llvm.org/docs/AddressSanitizer.html) | D | Runtime detection of classes of memory errors on executed paths. Instrumented test execution is required. |
| [ThreadSanitizer](https://clang.llvm.org/docs/ThreadSanitizer.html) | D | Dynamic race detection with overhead and platform constraints. It cannot establish all concurrency properties. |
| [Csmith, PLDI 2011](https://www.flux.utah.edu/paper/yang-pldi11) | R | Demonstrated bug finding through generated defined-behavior C programs and differential execution. Generated-program validity is important to oracle reliability. |
| [Alive2, PLDI 2021](https://web.ist.utl.pt/nuno.lopes/pubs/alive2-pldi21.pdf) | R | Evaluates bounded translation validation for LLVM IR. Bounds can miss bugs; this is not a universal decompiler verifier. |
| [Jepsen consistency models](https://jepsen.io/consistency/models) | D | Defines properties of operation histories. Match checks to the actual promised consistency model. |
| [NIST combinatorial testing](https://csrc.nist.gov/Projects/automated-combinatorial-testing-for-software) | D/R | Techniques for interaction coverage. Pairwise coverage is not coverage of all possible interactions. |
| [Playwright accessibility testing](https://playwright.dev/docs/accessibility-testing) | D | Integrates automated accessibility scans with browser tests and explains their incompleteness. Add manual/user checks when required. |
| [OWASP ASVS](https://asvs.owasp.org/) | D | Structured web-application security requirements. Select applicable requirements and retain evidence; tool output alone is not certification. |

## Architecture and formal methods

| Source | Class | Useful finding and limit |
|---|---|---|
| [Cockburn, original ports and adapters](https://alistair.cockburn.us/hexagonal-architecture/) | P | Separates application behavior from runtime adapters and supports independent driving. Does not justify interfaces everywhere. |
| [Fowler, Monolith First](https://martinfowler.com/bliki/MonolithFirst.html) | P | Discusses distribution cost and evolving boundaries. Practitioner argument with trade-offs, not proof that every system should start identically. |
| [AWS transactional outbox](https://docs.aws.amazon.com/prescriptive-guidance/latest/cloud-design-patterns/transactional-outbox.html) | D | Addresses database/message dual writes; consumers still need duplicate handling and ordering policy. |
| [ArchUnit](https://www.archunit.org/userguide/html/000_Index.html) | D | Executable dependency, layer and cycle rules. Such rules constrain structure, not all runtime properties. |
| [SQLite transactions](https://www.sqlite.org/lang_transaction.html) | D | Transaction and concurrency semantics used by the local experiment. Results must not be generalized to other DB engines. |
| [Microsoft CQRS](https://learn.microsoft.com/en-us/azure/architecture/patterns/cqrs) | D | Read/write models can serve different needs, with added complexity. Separate models need not imply separate databases. |
| [Microsoft event sourcing](https://learn.microsoft.com/en-us/azure/architecture/patterns/event-sourcing) | D | Historical reconstruction comes with event/schema evolution and adoption costs. It is conditional architecture, not the default for ordinary data. |
| [AWS saga orchestration](https://docs.aws.amazon.com/prescriptive-guidance/latest/cloud-design-patterns/saga-orchestration.html) | D | Explains coordinated steps and compensation across owners. This guide does not adopt the page's broad simplifications about all relational or NoSQL transaction capabilities. |
| [gRPC deadlines](https://grpc.io/docs/guides/deadlines/) | D | Explicit time bounds and propagation help bound RPC work. Verify language/runtime behavior and cancellation handling. |
| [Lamport's TLA+ overview](https://lamport.azurewebsites.net/tla/tla.html) | D | System specification with model checking/proof tools. Correspondence between model and application remains explicit work. |
| [TLC options](https://tla.msr-inria.inria.fr/tlatoolbox/doc/model/tlc-options-page.html) | D | Model exploration settings and resource trade-offs. Save model/configuration and report complete versus bounded/incomplete runs accurately. |
| [AWS formal-methods experience](https://lamport.azurewebsites.net/tla/formal-methods-amazon.pdf) | P | Concrete industrial use for difficult design questions. Experience does not make formal methods the cheapest choice for every task. |
| [Lean](https://lean-lang.org/) | D | Proof assistant and programming language. Applicability depends on a precise property and connection to actual implementation. |
| [Lean axioms and computation](https://lean-lang.org/theorem_proving_in_lean4/Axioms-and-Computation/) | D | Explains the role of axioms and computation in the trusted foundation. Review proof assumptions, not compilation success alone. |

## Delivery and operations

| Source | Class | Useful finding and limit |
|---|---|---|
| [Prometheus rule tests](https://prometheus.io/docs/prometheus/latest/configuration/unit_testing_rules/) | D | Repeatable time-series rule fixtures. Rule correctness and downstream notification delivery need separate checks. |
| [OpenTelemetry internal telemetry](https://opentelemetry.io/docs/collector/internal-telemetry/) | D | Collector telemetry can reveal its own processing behavior. Verify configuration and use an independent path for total pipeline failure. |
| [OpenTelemetry scaling](https://opentelemetry.io/docs/collector/scaling/) | D | Different signals/components have different scaling needs. Adding collectors is not automatically a cure for every bottleneck. |
| [k6 open/closed workload models](https://grafana.com/docs/k6/latest/using-k6/scenarios/concepts/open-vs-closed/) | D | Arrival and completion coupling affects offered load. Choose a workload matching actual demand. |
| [Google SRE, alerting on SLOs](https://sre.google/workbook/alerting-on-slos/) | P | Explains detection/precision trade-offs and error-budget-based alerts. Adapt thresholds to the service and traffic. |
| [Google SRE, canarying](https://sre.google/workbook/canarying-releases/) | P | Controlled exposure and evaluation limit release impact. A clean canary needs enough relevant traffic and meaningful signals. |
| [Google SRE, handling overload](https://sre.google/sre-book/handling-overload/) | P | Admission/throttling and bounded work address overload. Validate local capacity and user-visible degradation, not only steady-state speed. |
| [Principles of Chaos Engineering](https://principlesofchaos.org/) | P | Controlled experiments with steady-state hypotheses. Authorization, impact bounds and recovery remain prerequisites. |
| [SLSA 1.2](https://slsa.dev/spec/v1.2/) | D | Build/source provenance and verification controls. Provenance does not establish behavioral correctness. |
| [Reproducible Builds definition](https://reproducible-builds.org/docs/definition/) | D | Repeatability is defined against specified source, environment and instructions. It is distinct from semantic verification. |
| [Cindy Sridharan, Testing in Production](https://copyconstruct.medium.com/testing-in-production-the-safe-way-18ca102d0ef1) | P | Original discussion of deployment/release/post-release practices. Search-visible summary inspected; detailed screenshot mapping uses the user-provided image, not an asserted full-page audit. |

## Breadth and practitioner additions

| Source | Evidence / retained use | Limits |
|---|---|---|
| [IEEE Computer Society SWEBOK](https://ieeecs-media.computer.org/media/education/swebok/swebok-v4.pdf) | Disciplinary index for the [engineering map](ENGINEERING-MAP.md); retrieved PDF identifies v4.0a, August 2026 | Consulted for scope, not independently validated practice effect sizes; no handbook copied into this repository |
| [SEI ATAM](https://www.sei.cmu.edu/library/the-architecture-tradeoff-analysis-method/) | Established architecture evaluation method; use explicit quality-attribute trade-offs | A full workshop is unnecessary for a trivial change |
| [NIST SSDF 1.1](https://csrc.nist.gov/pubs/sp/800/218/final) | Lifecycle security practice framework | Guidance is not certification or proof of a secure product |
| [Brendan Gregg, performance methodology](https://www.brendangregg.com/methodology.html) | Firsthand specialist methods for workload characterization and bottleneck diagnosis | Diagnose the actual workload; no universal benchmark threshold |
| [DORA, delivery metrics](https://dora.dev/guides/dora-metrics/) | Measurement guidance for delivery outcomes and trade-offs | Avoid individual quotas, context-free comparisons and causal claims from a single metric |
| [W3C WCAG 2.2](https://www.w3.org/TR/WCAG22/) | Normative accessibility criteria for applicable web interactions | Automated checks cover only part of accessibility evaluation |
| [Willison, red/green TDD](https://simonwillison.net/guides/agentic-engineering-patterns/red-green-tdd/) and [agentic manual testing](https://simonwillison.net/guides/agentic-engineering-patterns/agentic-manual-testing/) | Firsthand advice on regression feedback and real workflow checks | No universal effect size inferred; keep independent expected behavior |
| [Steinberger, shipping at inference speed](https://steipete.me/posts/2025/shipping-at-inference-speed) | Firsthand workflow experience; make software directly executable by agents | Personal results and tool preferences are time- and context-specific |
| [Böckeler, harness engineering](https://martinfowler.com/articles/harness-engineering.html) | Practitioner synthesis of guidance and feedback for coding agents | Additional controls must justify maintenance and false-rejection costs |
| [Karpathy, 2025 year in review](https://karpathy.bearblog.dev/year-in-review-2025/) | Firsthand examples of rapid software exploration | Prototype generation does not establish operational reliability |

The [practitioner selection](PRACTITIONER-IDEAS.md) states when and how these ideas enter the workflow. The breadth map is our synthesis; it is not a claim that every software-engineering specialty has been exhaustively surveyed.

## Local material and skill decisions

The original preparation reviewed a private collection of 67 transcript-derived materials, curated textbook chapters, review notes, and the local skills below. Its referenced subtitle directory was unavailable, so this was an assessment of curated material and its index, not a fresh audio/transcript audit. The collection reported no independent behavioral skill evaluations. The private materials and source inventory are not distributed here. These research materials are not runtime dependencies.

| Local source | Decision | Added value / limitation |
|---|---|---|
| `sc-test-strategy` | H: retain principles | Real DB/provider boundaries, failure semantics, risk-to-check matrix. Extend with full taxonomy, recipes and evaluator controls. |
| `sc-architecture-review` | H: retain principles | Concrete use-case trace, ownership, atomicity and minimal alternatives. Extend with measurable quality attributes and enforcement. |
| `sc-code-quality` | H: retain principles | Behavior preservation, constraints, timeouts and integrity. Keep distinct from cosmetic uniformity. |
| `sc-domain-modeling` | H when domain warrants it | Explicit states, invariants and consistency boundaries; no universal tactical DDD requirement. |
| `sc-ai-evaluation` | H: retain principles | Independent outcomes, full-cycle cost and bounded work. Extend with receipts, negative controls and stage-specific acceptance. |
| `textbook/REVIEW.md` and `SKILL_CHECKS.md` | H: use as critique | Already correct overbroad claims and list adversarial scenarios; do not relabel editorial review as behavioral evidence. |
| User-provided `triz-for-programmers` skill | M: optional idea source | Useful experiment-oriented trade-off framing. Skill itself states it is not a theorem. No independent benefit estimate was found or measured here. A self-contained procedure is included in [METHODS](METHODS.md#trade-off-experiments-triz-inspired). |
| User-provided `methodology-selector` skill | M: routing aid | Separates trade-off, incident, bottleneck and product uncertainty; avoid method ceremony for routine work. Routing is included in this project's `factory-select-method` skill. |
| Archived `triz-general` | Not a default software skill | Overlaps software TRIZ; general analogies add no demonstrated benefit here. |
| Installed `skill-creator` | H for packaging this task | Concise scope, progressive references, structural validation and independent forward-testing guidance. Structural validation alone is insufficient. |

Other installed skills predominantly address career, legal, media, games or external apps and are not generic factory defaults. Their existence is not evidence of relevance. The installed codebase-memory skill remains a structural-navigation tool, not a correctness oracle.

A private source inventory was retained during the original preparation. It is excluded from this public export. Prior project experience informed the distinction between reference/replay evidence and broad implementation claims; no historical test result is presented as newly verified here.

## Decisions about evidence

We retained ordinary software-engineering mechanisms with clear failure models and documented operation. Advanced tools are Medium unless the task elevates them. Factory case studies inform hypotheses, not blanket promises of unattended reliability. No source establishes that this entire proposed factory produces arbitrary reliable software by itself; that requires a task-specific pilot with independently evaluated outcomes.
