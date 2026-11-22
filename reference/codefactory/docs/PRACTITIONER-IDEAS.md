# Ideas from people building with coding agents

Firsthand accounts are useful for discovering practices, but do not establish universal productivity or reliability. The H/M ratings below are this guide's assessment **under the stated trigger**. Read the linked originals for context; the procedures and acceptance conditions are our synthesis. Checked 2026-11-15.

| Source and idea | Priority / use when | How to apply here | What would justify keeping it |
|---|---|---|---|
| **Simon Willison:** [red/green TDD](https://simonwillison.net/guides/agentic-engineering-patterns/red-green-tdd/) | H for a behavior change with a testable contract | Establish a meaningful failing test before the repair; confirm it fails for the intended reason, then run it after the change. Include a valid alternative to avoid overfitting the implementation. | It detects the original fault and preserves required behavior; an import error or preexisting green test is not the desired red phase. |
| **Simon Willison:** [agentic manual testing](https://simonwillison.net/guides/agentic-engineering-patterns/agentic-manual-testing/) | H when unit checks leave a real user/runtime boundary untested | Let the agent launch and use the actual CLI/app/browser workflow. Record inputs, observations and artifact identity; convert stable discovered defects into regressions. | The installed/assembled product completes the task. A screenshot or narrated claim alone does not establish correctness. |
| **Peter Steinberger:** [shipping at inference speed](https://steipete.me/posts/2025/shipping-at-inference-speed) | H for making tools directly exercisable; M for workflow experiments | Provide a stable CLI/API, fast targeted checks and inspectable logs so the agent can close the execution-feedback loop. Try workflow changes on representative tasks. | Lower feedback time and rework without increased escapes. His model/language choices and reported pace are personal, time-specific experience. |
| **Birgitta Böckeler:** [harness engineering](https://martinfowler.com/articles/harness-engineering.html) | H when recurring failures need more than another prompt | Combine concise guidance before generation with executable feedback after it. Put durable rules into tools/checks and retain judgment for decisions that cannot be encoded well. | A known failure is prevented or detected, with acceptable false rejection and maintenance cost. Avoid adding overlapping instruction layers without observed benefit. |
| **Andrej Karpathy:** [2025 year in review](https://karpathy.bearblog.dev/year-in-review-2025/) | M for rapid exploration and small enabling tools | Use inexpensive prototypes to discover a useful interface or test an idea. Before relying on one, establish ownership, explicit contracts, reproducible execution and checks appropriate to its consequences. | A useful result survives independent task-level validation. Fast generation and a convincing demo do not establish maintainability or production reliability. |

These are selected relevant voices, not a ranking of people. The repository also draws on the firsthand [OpenAI harness report](https://openai.com/index/harness-engineering/) and [StrongDM factory account](https://factory.strongdm.ai/), listed with limits in [SOURCES](SOURCES.md).

## Transfer the useful part, test the claim

1. Identify the failure or delay the advice could address in the target repository.
2. Try one bounded change on representative work, preserving the acceptance contract.
3. Compare useful completed outcomes, escapes, rework, review time and total cost. Retain unsuccessful trials too.
4. Keep the practice if its benefit persists; remove unnecessary process when it does not.

Do not turn “read less code,” “write more tests,” “use more agents,” or “ship faster” into a universal rule. Inspection depth, test choice and autonomy depend on failure consequences and actual evidence. [METR's early-2025 randomized study](https://metr.org/blog/2025-07-10-early-2025-ai-experienced-os-dev-study/) and [2026 update](https://metr.org/blog/2026-02-24-uplift-update/) illustrate why measured effects and changes in the study population/tooling need careful interpretation; neither gives a universal forecast for this factory.

For everyday work, start with [factory-develop](../skills/factory-develop/SKILL.md). This page is optional background; it adds no external skill dependency.
