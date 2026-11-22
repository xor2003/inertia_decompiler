# Codefactory for this repository

The root `AGENTS.md` activates this workflow automatically for development tasks. `CLAUDE.md` already requires reading that file at startup. Agents following those repository instructions do not need a separate user reminder or a globally installed skill. Instructions guide agent behavior; they do not themselves prove that a check ran or replace executable gates.

Start with [factory-develop](skills/factory-develop/SKILL.md). Use the [engineering map](docs/ENGINEERING-MAP.md) when identifying risks, then open only the supporting procedure needed for the change:

| Task | Procedure |
|---|---|
| Choose evidence from failure modes | [factory-select-tests](skills/factory-select-tests/SKILL.md) |
| Build an independent oracle and effective tests | [factory-write-tests](skills/factory-write-tests/SKILL.md) |
| Make consequential architecture decisions | [factory-design-architecture](skills/factory-design-architecture/SKILL.md) |
| Judge the actual final artifact | [factory-evaluate-change](skills/factory-evaluate-change/SKILL.md) |
| Select formal methods or problem-solving experiments | [factory-select-method](skills/factory-select-method/SKILL.md) |
| Improve controls after observed failures | [factory-improve](skills/factory-improve/SKILL.md) |

## Apply it to the decompiler

1. Read the canonical root and component instructions. Use the existing project map and test-focus tool to find the owning layer and focused checks. Preserve other work in the checkout.
2. For a defect, reproduce the actual failure before editing. Freeze the required behavior and relevant source/configuration identities; distinguish a code defect from missing fixtures, environment problems or invalid evidence.
3. Choose the smallest causal repair at the owning layer. Add a meaningful regression only where existing checks leave a gap. A change to an acceptance gate needs positive and negative controls; never fix a failure by weakening the oracle.
4. For semantic changes, satisfy the root function-fix contract and applicable pipeline gates. Preserve memory/register/flag/control effects and all required function results. Compilation or attractive C alone is insufficient.
5. For optimizations, measure representative validated work and relevant resource bounds before/after with comparable inputs, cache state and concurrency. Retain raw measurements and refuse unsupported speedup claims. Existing telemetry and benchmark tools are the starting point.
6. Review the final diff and evidence. Report passed, conditional, refused, failed and unavailable checks separately. Do not claim full-project acceptance from a focused run.

Architecture boundaries have executable enforcement in [the architecture guard](../../tools/dev/check_decompiler_architecture.py). When changing an import restriction, exercise ordinary, parent-namespace, relative and renamed imports as applicable, plus permitted imports. A directory convention or a prose warning alone does not enforce a dependency boundary. Retain existing reviewed compatibility exceptions; do not add an exception just to make a failing check green.

Use existing commands and budgets from [agent execution](../agent-execution.md); generic examples in the guide never authorize heavier execution or replace project-specific requirements. For a small metadata or documentation change, keep the workflow small.

Compiler-toolchain fixtures bind inputs to the checkout. Keep pytest temporary directories inside the checkout using its workspace plugin/defaults; moving them outside can correctly trigger path-containment refusals. Use an isolated writable checkout when the original is read-only, rather than relaxing those checks.

Native builds can change which implementation a test exercises. Record the loaded module paths when diagnosing a Python/Cython discrepancy. Prefer real input files, public configuration and subprocess boundaries to replacing same-module functions: native direct calls can bypass such replacements. When observing a cache, first prove that the observer sees a real uncached call, then check reuse and invalidation. A stale compiled test module can shadow a newer Python test; preserve its identity and rebuild or quarantine that specific test artifact before rerunning. Keep applicable production native modules enabled.

For cached acceptance decisions, test a valid-to-invalid source change that preserves file size and modification time. Every cache below the verdict must invalidate correctly, including parsed syntax: a content hash in the outer attestation does not repair a stale inner cache. Bind the syntax-cache key to the actual bytes parsed and measure the added read/hash cost. The import-attestation regression exercises this failure through the native runtime boundary.

The current broad `quality-hard` gate invokes automatic Ruff fixes across promoted files. In a shared dirty checkout, diagnose it without rewriting unrelated files using `make quality-hard PYTHON=./.venv/bin/python RUFF_OUTPUT_FLAGS='--quiet --output-format concise --no-fix'`. This still reports lint violations and fails the gate; it does not excuse them. Use scoped `lint-iteration` for owned repairs. A failing broad gate remains a reported limitation even when focused checks pass; do not silently waive it or claim the whole repository is clean.

## Provenance and updates

The guide is copied from [xor2003/codefactory](https://github.com/xor2003/codefactory) at the exact commit recorded in [ORIGIN.json](ORIGIN.json). Required skills and documentation are bundled with relative links. The optional upstream experiment and historical logs are omitted; [validation scope](docs/VALIDATION.md) explains their limits.

To update, select and review a new upstream commit, replace the recorded upstream files, and regenerate their SHA-256 entries. Preserve this integration note and the local validation-scope note. Check link resolution, unchanged upstream file hashes, root instruction precedence and relevant repository gates before accepting the update. Never silently follow an unpinned branch during a development task.
