# Coverage of the supplied slide

Source: user-provided screenshot of the talk, showing a testing lifecycle diagram credited to Cindy Sridharan. The slide is a useful inventory, not an exhaustive standard or a requirement to run everything.

| Slide item(s) | Where handled | Classification / use |
|---|---|---|
| Unit, functional, component tests | V03/V04, TEST-DESIGN | Behavior at selected scopes |
| Fuzz tests | V09, R3 | Generated/mutated input with relevant detectors |
| Property-based tests | V07, R2/R4 | Laws and sequences grounded in requirements |
| Formal verification | V13/V14, METHODS | Conditional model/proof techniques |
| Static analysis, lint | V02 | Enforce selected source constraints |
| Mutation tests | V11 | Challenge assertions; inspect equivalent/invalid mutants |
| Coverage tests | VERIFICATION, TEST-DESIGN | Coverage is a diagnostic measure, not a correctness oracle |
| Benchmark, performance tests | V15/V16, R6 | Workload-specific measurement and regression |
| Contract tests | V05, R5 | Compatibility of independently evolving boundaries |
| Acceptance, regression tests | V01/V29, R1 | Requirements and preserved behavior |
| Smoke tests | V06, R3/R10 | Narrow checks of assembled/installable artifact |
| Usability, UI/UX tests | V21/V30, R9 | Behavior, accessibility, visuals and user judgment |
| Penetration tests, threat modeling | V20, R11 | Scoped security evidence and risk identification |
| Integration tests | V04 | Can run before production; real relevant boundaries |
| Tap compare, shadowing, teeing | V25 | Compare realistic traffic with isolated effects |
| Load tests | V15, R6 | Offered demand, tail behavior, saturation/recovery |
| Config tests | V26, R10 | Valid/critical combinations and invalid config rejection |
| Soak tests | V16, R6 | Accumulation and long-running behavior |
| Canarying | V24, R12 | Controlled exposure with decision/recovery rules |
| Monitoring | V22/V23, R7/R8 | Observe product and monitoring-system health |
| Traffic shaping | V15/V24/V26, R6/R12 | Control load/exposure; verify routing and rejection effects |
| Feature flagging | V24/V26, R10 | Release mechanism with interaction/cleanup obligations |
| Exception tracking | V17/V22, R7 | Failure signal; test capture, context, redaction and delivery |
| Profiling | V15/V16, R6 | Diagnose measured costs; not behavioral verification |
| Logs/events, tracing | V22, R7 | Validate signal completeness, correlation and meaning |
| Chaos testing | V17, R12 | Hypothesis-driven bounded resilience experiments |
| A/B tests | V31 | Product hypothesis with guardrails; not general correctness |
| Dynamic exploration | V30, R9/R14 | Charter-driven discovery, then reproducible regressions |
| Real-user monitoring | V21/V22/V24 | Observed user performance/errors; sampling/privacy/bias matter |
| Auditing | V20/V22/V32 | Recorded actor/action/outcome and evidence integrity |
| On-call experience | factory-improve, R14 | Incident evidence → causal analysis → durable improvement |

Additional needs covered in this guide include independent oracles, semantic equivalence, concurrency histories, migration/recovery, artifact provenance, evaluator integrity, and architecture enforcement. Diagram positions are not exclusive: many checks belong at several lifecycle stages.
