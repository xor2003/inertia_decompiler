# Agent Execution Rules

These are mandatory supplemental execution rules referenced by `AGENTS.md`.
They do not relax its architecture or function-fix acceptance contract.

### Bounded Repairs

Use one failing contract as the unit of work. Keep the following information
in the existing issue, test or handoff. No separate planning file is required.

1. **Reproduce.** Record the input and mode, first typed cause, responsible
   producer, expected behavior and smallest failing check. Trace dependencies
   back from the terminal result. Separate resource failures from missing proof.
2. **Group.** For a matrix, group cases only when they share the same failed
   invariant and evidence. Pick one representative and a control that must
   still refuse. Preserve the other case IDs for replay.
3. **Repair.** Test one hypothesis at the earliest responsible layer. Include
   all affected consumers of a changed contract. Keep unrelated cleanup out.
   Follow the [time limits](../AGENTS.md#fast-troubleshooting-mandatory) and
   [linter cadence](#linter-cadence).
4. **Decide.** If the same refusal returns after a targeted attempt, send the
   before/after evidence to [semantic review](#selective-delegation). Identify
   a discriminating check or missing fact before retrying. If a new cause
   appears, record it separately and verify which original failure cleared.
5. **Verify.** Replay the original input, then affected cases on stable sources.
   Count only individually verified cases under the plan's acceptance rules.
   A passing representative cannot close a group. Record remaining causes in
   [known issues](known-issues.md) and continue with the next unblocked item.

### Regression Tests And Local Gates

- Check yourself with unit tests
  ([AGENTS.md](../AGENTS.md#self-check-with-unit-tests-mandatory)): after every
  change, run the focused unit tests of the owning layer yourself before
  stating a result. A repair is red before and green after; a new contract gets
  its own test with the control that must still refuse. Sweeps, original-input
  replays and gates follow and do not replace them.
- When an issue is reproducible and worth preventing, add a focused regression
  at the responsible layer. Demonstrate failure before the fix and success
  afterward; include relevant boundary and refusal cases. Reuse existing coverage
  rather than duplicating expensive tests without a distinct obligation.
- Test required behavior, not incidental formatting. Replace a brittle assertion
  only with evidence-backed equivalent or stronger coverage; use compiled-C
  behavioral checks when useful. Prove important oracles reject corrupted cases.
- Admit important new regressions to the appropriate routine pipeline. Document
  genuinely slow or external-only coverage and why it is not in the fast lane.
- Add general gates when a demonstrated failure class justifies their runtime
  and maintenance cost. Require an owning layer, clear diagnostics, valid and
  deliberately corrupted controls, and routine-pipeline enrollment. Never treat
  machine-storage validity as proof of emitted-C variable initialization.
- Introduce valuable gates proactively; separate approval is not required.
  Prefer extending an existing gate over adding a duplicate. Check invariants
  at the earliest boundary with sufficient evidence, and report the function,
  stage, violated invariant and relevant typed evidence. Measure added runtime;
  keep cheap checks in the normal path and expensive checks in an explicit
  test lane without weakening mandatory semantic validation.
- Follow [linter cadence](#linter-cadence) on owned paths. Keep project venv
  and per-directory configuration. Make quality-gate targets (`ruff`, `ruff-all`,
  `ruff-files`, `linters*`, `quality*`) run Ruff read-only by default and
  must never rewrite source; `RUFF_OUTPUT_FLAGS='... --no-fix'` remains a
  force-check-only override.
- Add linters or enable additional checks when they reliably prevent observed
  defects. Keep configuration shared between direct invocations and Make, test
  enforcement, and report existing debt without hiding or weakening findings.
- Use `PYTHON_JIT=1` and nice 10 for Python commands. Set `PYTHONHASHSEED=0`
  before launching direct pytest or compiler-coverage/decompiler integration
  processes, as Make already does; an unset seed correctly prevents semantic
  cache reuse. Changing the variable inside a running interpreter does not
  establish a deterministic interpreter for integration acceptance.
  `nice -n 10` is a relative adjustment: a worker already running at nice10
  must invoke Python/pytest directly to preserve10. Check inherited niceness
  with `nice`; do not stack prefixes and accidentally run tests at nice19.
  Run pytest with up to six
  workers, short tracebacks, and duration reporting so the slowest tests are
  visible on every run. The user-authorized aggregate test limit is independent
  of linter and decompiler pools; concurrent pytest jobs share those six slots.
  Partitioned suites use at most six concurrent serial pytest processes;
  retain their lower heavy/exclusive limits instead of nesting xdist pools.
  The small `decompiler-contracts` precheck caps its pool at two (one for a
  serial request); measured interpreter startup outweighed six-worker gains.
  The wall-budgeted comparator admission stage defaults to two workers (one
  for a serial request), while `PYTEST_WORKERS=6` still governs later suites.
  `COMPARATOR_PYTEST_WORKERS` explicitly overrides this independent pool.
  This avoids observed contention-induced refusals; proof budgets never increase.
  `test-pipeline-fast` waits for contracts and then fail-fast comparator
  admission before launching the broad suite, including under parallel Make.
  Every standalone pipeline tier also runs `binary-budgeted` before the unit
  pool. This phase caps transitive-call proofs at two workers (one when
  requested); six concurrent copies reproduced deadline refusals. Keep these
  controls out of the broad unit inventory, without raising proof timeouts.
  The unit and relational lanes print failed node IDs, phases and existing
  tracebacks immediately through `tools.dev.pytest_live_failures`; final pytest
  summaries and exit codes remain authoritative. Its subprocess integration
  checks run serially to avoid nesting an xdist pool inside the six-worker pool.
  Use `make ... PYTEST_WORKERS=6` to select six workers in both Make's focused
  tests and the curated pipeline, or run
  `./.venv/bin/python tools/dev/test_pipeline.py --pytest-workers 6`
  with the environment above. The pipeline accepts 1-6 and defaults to three;
  `--msc6-workers` controls external compiler constructs, not pytest workers.
- Use ty for type checking. Make passes the selected Python interpreter
  to every ty target. For files outside the promoted set, run
  `nice -n 10 env PYTHON_JIT=1 .venv/bin/python -m ty check --python .venv/bin/python --output-format concise --error-on-warning path.py`.
  Cython owns native compilation. Build the affected modules explicitly.
  For the isolated cohort, use `make cython-smoke CYTHON_MODULES="..."`
  after building VEX as described in the [README](../README.md).
- Prefer the existing parallel Make linter targets. Avoid overlapping broad test
  gates or concurrent tools writing the same mutable cache.
- Batch related test nodes in one pytest invocation. Start a fresh interpreter
  per case only when its isolation contract requires it; repeated native imports
  have cost about 20 seconds per otherwise trivial case in this workspace.
- Finish source-writing linters and native builds before provenance-sensitive
  comparator tests. Keep semantic sources and generated artifacts frozen until
  those tests finish: even a comment edit can intentionally invalidate a proof.
  Preserve a rejected run's evidence, then rerun on the stable tree; do not
  relax freshness checks or increase proof budgets to mask the race. Use fewer
  test workers when shared-host contention consumes wall-clock proof budgets.
- Avoid adding to files already over 350 lines where practical. Extract a focused
  owner when warranted, but do not turn a small fix into a size-only refactor.

### KVM Test Requirements

SSA/Z3 comparison, VEX lifting, static IR/Alias analysis, Unicorn replay and
host GCC tests do not require KVM. Mark every test that executes a KVM-backed
DOS runner with `@pytest.mark.requires_kvm`, including indirect compiler
execution through decompiler CLI recompilation validation. Use function-level
marks in mixed modules; mocked runners and missing-tool controls remain static.
The collection hook probes KVM only for marked tests and records unavailable
access as skipped evidence. A skip is not native acceptance. Run the static
subset with `-m "not requires_kvm"` and native execution with `-m requires_kvm`;
keep both in the applicable acceptance run.

### Linter Cadence

Use explicit owned paths, not the entire shared dirty tree. A development
iteration is a coherent edit plus its focused regression, not each keystroke.
Treat `ruff check --fix` as a write. For Cython modules, follow the
[Ruff policy](ruff-policy.md#automatic-edits-in-cython-modules). Verify
`inertia/ruff.toml` is present before autofixing under `inertia/`. If missing,
use `--no-fix` until the policy is restored. Do not bypass discovery with
`--config pyproject.toml` or override the fixable rules.

| When | Checks |
| --- | --- |
| Python edit iteration | `make lint-iteration FILES="path.py test_path.py"`: Ruff autofix, then the type/doc/owned-access/loud-exception ratchet. Includes new and unpromoted files. A new or touched broad `except` or `contextlib.suppress` must re-raise, exit, or catch a specific type. Run the relevant focused regression. |
| Completed implementation or changed interfaces | Run scoped ty (`ty-files`). Check skipped files directly with the shared configuration, including new owners and third-party boundaries. |
| CLI or layer-boundary import changes | Run `architecture-check-fast` before native or xdist tests; scoped lint/type checks do not validate the architecture import policy. |
| Compiled Python/Cython changes | Applicable Cython build and smoke tests after source stabilizes, before proof tests. No rebuild for unrelated Python or documentation edits. |
| Module removal, moves, import/entry-point changes | Basta unused-file scan; Vulture for dead-code changes. These need repository context, not a per-edit loop. |
| Complexity refactors | Scoped Lizard when its metric is relevant; Ruff already checks configured complexity rules every iteration. |
| Documentation-only edits | Review links/content and applicable context checks; no Python linters or compiler smoke. |
| Semantic integration / PR checkpoint | Existing `quality-dev`, `quality-fast`, `quality-hard` and pipeline obligations still apply at their documented checkpoints. Repository-wide typing/dead-code/complexity scans remain integration checks. |

Example for an edit to the path formatter and its test, starting at nice 0.
Substitute your owned paths before running the fixer.

```sh
rtk proxy nice -n 10 make lint-iteration PYTHON=./.venv/bin/python FILES="tools/dev/compact_paths.py tools/dev/tests/test_compact_paths.py"
```

Do not run broad ty, full Cython builds, Vulture, Basta, or Lizard after every
small edit. Do not rerun an unchanged successful check merely to report it;
rerun when its inputs or dependencies change, a failure remains, or an
integration gate requires it. Finish Ruff autofixes before parallel read-only
checks and freeze semantic sources before proof tests. Keep full diagnostics
in logs; report scope, exit status, counts and actionable failures only.
`lint-iteration` is an inner-loop check, not semantic or full-plan acceptance.

### Clear Code

Required four-question review:
1. What layer? Why earliest correct layer?
2. What invariant does it fix? What test proves it?
3. What corpus result improved? What might regress?
4. Architectural or temporary rescue? If temporary, what replaces it?

- Prefer descriptive domain names and straightforward control flow. Code should
  communicate intent without requiring readers to reconstruct the algorithm.
- Add comments where they explain non-obvious reasoning, invariants, constraints,
  or proof obligations. Explain why, not obvious assignments; keep comments
  accurate when changing the implementation. Docstrings remain mandatory.
- Extract meaningful magic values into named, typed constants at their owning
  layer, especially repeated values and domain limits. Do not replace every
  obvious zero or one with a name or introduce configuration without a need.
- Split complex conditions into meaningfully named Boolean variables or focused
  predicates before using them. Preserve short-circuit evaluation, evaluation
  order, side effects, and guards against invalid accesses.
- Extract focused helpers when they clarify a coherent operation or remove real
  duplication. Do not create wrappers or meaningless names merely to satisfy a
  complexity threshold. Apply improvements to touched code, not unrelated files.
- The shared Ruff configuration enforces `C901` (complexity above 10) and
  `PLR0916` (more than five Boolean terms in an if condition), alongside bug,
  type and missing/empty docstring checks. `PLR0916` requires preview mode;
  preview-only rules require explicit selection. Direct Ruff and Make
  invocations must use this same configuration.
- Do not enforce docstring punctuation/layout or blanket numeric-constant
  extraction (`PLR2004`). Register widths, masks and test expectations often
  read better literally; name meaningful domain limits when that adds clarity.
  Explicit branches/loops are allowed instead of forced ternaries, any/all or
  comprehensions. See [the Ruff policy](ruff-policy.md) for rationale and scope.
- These checks are guardrails, not proof of clarity: review comment usefulness,
  descriptive names, constants outside comparisons, and complex expressions the
  rules do not cover. Do not silence findings with blanket exclusions or weaken
  thresholds. Record legacy violations honestly and fix them as files are touched.

### Failure Visibility

- New or touched semantic failure paths must retain a typed reason at their owning
  layer, with function/callsite identity, the failed operation, and available
  versus required evidence or capabilities. Preserve causes through reporting
  and process/JSON boundaries; do not collapse distinct failures into an opaque
  `None`, `callee_incomplete`, or terminal status without diagnostic context.
- Report the terminal outcome separately from its unresolved dependency causes.
  A recovered attempt is not a current root cause. Dependency links must come
  from actual proof/operation records, never from message substring matching or
  guessed address ordering. Explicitly mark unavailable cause information.
- Distinguish admission deadline/work-limit exhaustion, missing evidence, stale
  evidence, unsupported inputs, and a proved semantic mismatch. A timeout is not
  evidence of a logical dependency cycle or semantic impossibility.
- Expose recorded stage timings and repeated-work/cache counters when available.
  Collect them at operation boundaries without replacing proof-bound producer
  identities or recomputing proofs for logging. Keep routine overhead bounded;
  expensive tracing remains optional and clearly labelled.
- Report source/native provenance from retained build identities and loaded paths.
  Missing provenance is UNKNOWN; mtime alone does not prove a native module stale.
  Make a source test shadowed by a compiled test module visible in test evidence.
- Provide a concise user-facing failure summary and a retained, versioned,
  machine-readable diagnostic artifact. Bound displayed output under the tool
  output rules; preserve the full causal evidence and disclose any retention
  limit or unavailable metric. Do not require a temporary probe to understand
  a known failure family.
- Regression tests must cover useful failure output, resolved-versus-unresolved
  dependencies, missing diagnostic data, and preservation across serialization.
  Correct diagnostics do not substitute for fixing the underlying failure or
  for semantic acceptance.

### Measured Performance Work

- Apply the fast-troubleshooting thresholds in `AGENTS.md`. Measure the focused
  reproducer separately from the integration run, and retain the first failing
  typed contract, input identity, command, and elapsed wall time.
- To isolate a native near-call stack effect, use
  `tools.dev.repro_near_call_stack_effect` with the original executable, its
  authenticated declaration, and explicit site, continuation, and target
  coordinates. Repeat `--call` for the few sites in the fix. The JSON receipt
  records the proof chain, fact counts, and elapsed time. Exit 4 means a proof
  refusal and exit 124 means the probe exhausted its wall budget.
- When a proof or fast path binds producer identities, do not profile it by
  replacing those functions with counting wrappers. That can deliberately
  disable the path being measured. Prefer `sys.monitoring` events and verify
  that the producer identities remain unchanged. Confirm results with an
  ordinary uninstrumented run; label measurements from altered producers as
  diagnostic-only, not representative timing or coverage.
- Optimize code or tests on demand when measurements show a meaningful execution
  or development bottleneck. Correctness remains first; optimization need not
  wait for every other plan step to finish.
- Profile current HEAD before selecting work. Preserve accepted optimizations and
  consult rejected experiments before repeating them. Expand Cython coverage only for
  measured Python hotspots with controlled end-to-end evidence.
- Record cache state, worker count, timing conditions, before/after results and
  semantic acceptance. A faster microbenchmark or fewer scans is not an
  end-to-end improvement. Keep plan-specific gain thresholds and memory limits.
- For in-process diagnostic hooks, first prove they execute in the analysis
  worker. Parent counters do not observe forked/clean-worker state. Direct-address
  probes may require both `INERTIA_OTEL_PROFILE_IN_PROCESS=1` and
  `INERTIA_DIRECT_ADDR_FORCE_THREAD=1`; these are diagnostic settings, not defaults.
- For stack sampling, match the existing worker: use
  `INERTIA_FORK_STACK_DUMP_SEC` for fork children and
  `INERTIA_THREAD_STACK_DUMP_SEC` for daemon threads or the main-thread
  process-alarm lane. Normal clean workers disable fork execution, so the
  fork sampler cannot observe their recovery. Verify actual samples;
  an empty log from the wrong switch is not evidence of an idle worker.
  Prefer the matching sampler over changing worker mode for observation.
- Also verify that a diagnostic run did not return a cached function. For a
  bounded in-process probe, use a temporary cache namespace/directory instead of
  deleting shared caches; confirm actual stage observations before interpreting
  an empty counter as absence of behavior.
- Worker stdout/stderr may be captured and discarded on timeout. Write bounded
  diagnostic events to a dedicated file and verify them there; missing console
  hook messages do not establish that a stage was not executed.
- A timeout worker may exit without running Python `finally`. Collect its exit
  status, elapsed time and before/after source hashes in the supervising process;
  keep worker-local typed events separate. A missing terminal receipt is missing
  evidence, not success. Do not invent elapsed time when the supervisor did not
  measure it.
- Remove or consolidate tests only after proving duplication, supersession or
  obsolete requirements. Do not reduce coverage, suppress diagnostics, shorten
  timeouts indiscriminately, or hide failures to improve timings.

### Selective Delegation

The coordinator chooses a worker for each assignment. This does not change
the parent model. Use a fresh context when selecting a model explicitly
(`fork_turns="none"`) and include the required project instructions.

| Assignment | Worker | Expected result |
| --- | --- | --- |
| Verification, focused reproduction, local test repairs | `gpt-6.2-sol` / `medium` | Command, mode, exit, counts, evidence path and any test diff |
| Semantic analysis, repeated refusal after a targeted attempt | `gpt-6.3-astra` / `xhigh` | First violated invariant, owning layer, evidence and next discriminating test |

Only one agent may edit at a time, including the coordinator. Name the writer
and paths before edits. Wait for explicit release or confirmed completion
before handing off. Autofixes, generated source and native activation count
as writes. Other agents may inspect evidence or run independent read-only
checks with separate logs and caches. Freeze inputs throughout proof runs.
If a requested model or effort is unavailable, disclose the limitation and
continue independent work without claiming that delegation occurred.

- Check worker status before assigning follow-up work. Use `followup_task` to
  restart a completed or idle collaboration agent; `send_message` only queues
  a message and does not start its next turn. Do not count queued messages as
  active work or wait for an agent that has not been restarted.
- For a bounded task with a settled diagnosis and exact source anchors, start
  with the reproducer and owned seams; do not repeat repository exploration.
  Reuse guidance already read in the current context. At the task's declared
  checkpoint, require a failing regression or reviewable implementation delta.
  If a live delegated job is still only reading, verify its process identity,
  stop it, preserve its evidence, and implement locally instead of launching
  another investigation. Review known defects before counting a worker's green
  tests; never change a refusal fixture merely to avoid the defect it exposed.
- Keep agents off the critical path once a reviewable patch and focused results
  exist. Check long tasks at a 15–20 minute checkpoint; if only harness cleanup
  or reporting remains, preserve the patch and take over that bounded work.
  Verify process identity and terminal status when interrupting. A checkpoint
  is not a timeout-based restart, and never waives review or required checks.
- Give workers existing fixtures and one minimal reproducer. Prefer ordinary
  pytest tests to a new standalone diagnostic framework; avoid spending a
  handoff cycle refactoring temporary report scripts to satisfy production
  lint rules. Production code and permanent tests retain their required gates.
- Before changing a shared IR contract, identify its value, address and proof
  consumers and coordinate their updates together; producer-only success is
  not a complete implementation of that contract.
- Integrate a coherent reviewed slice before starting another expansion of it.
  Batch its final focused checks on stable sources. Keep repeated evidence
  refreshes and full gates for changes that invalidate their inputs or for the
  actual integration checkpoint; do not substitute more staging for delivery.
- Agents may be started on demand, not automatically for every step. Prefer one
  bounded independent task initially; add workers only when expected wall-time
  savings justify their token and coordination cost. Do not delegate the next
  blocking action and then idle while waiting for it.
- Use [Devin handoff](devin-handoff.md) only with explicit user authorization
  for Devin. For local workers, supply exact
  ownership, current evidence, accepted/rejected experiments, deliverables,
  verification expectations and a stop condition; do not copy unnecessary history.
- Avoid overlapping edits, duplicate investigation, repeated broad profiling and
  concurrent broad gates. Tell agents to preserve others' changes. Review their
  evidence and patches before integration, and close agents when no longer needed.

### Token-Efficient Command Output

- Default tool-response budget: at most 20 lines and 2 KiB per command.
  The root `AGENTS.md` also applies this limit to the combined response from
  batched commands. If raw output exceeds it, overwrite
  `.cache/agent-tool-output/latest.log` with that full raw output; keep required
  test and acceptance logs separately.
  Summarize before returning output; a token cap alone only truncates noise.
  Save full logs, report exit status/counts/new actionable failures and the log
  path, then read exact needed ranges. Avoid full dirty-tree inventories,
  metadata catalogs, repeated guidance and bulk document dumps. Expand only
  when the specific diagnostic requires it; preserve complete raw evidence.
- View saved logs with `rtk proxy nice -n 10 env PYTHON_JIT=1 .venv/bin/python tools/dev/compact_paths.py --legend < run.log`. One pass abbreviates all supported paths: `X16/`, `TEST/`, `DU/`, `REF/`, `SCRIPTS/`, and repository-root `./`. These are display aliases, not filesystem paths. Keep full raw logs and use canonical paths in commands, links and proof receipts; never feed compact output into machine validation.

- Keep Make's quiet recipe mode enabled; use `make Q=` only when the expanded command itself is needed for diagnosis.
- Keep `RUFF_OUTPUT_FLAGS`, `TY_OUTPUT_FLAGS`, `PYTEST_OUTPUT_FLAGS`, and `LIZARD_OUTPUT_FLAGS` compact by default; override one explicitly only when deeper diagnostics are needed.
- Prefer tool-native compact modes that preserve findings: Ruff quiet/concise, ty concise with warnings treated as errors, pytest short-traceback/no-header, and Lizard warnings-only. Never use Ruff silent, pytest no-summary/warning suppression, Vulture confidence filtering, or similar flags that hide actionable diagnostics.
- For broad gates, retain complete stdout/stderr in a temporary log and report only the exit status, pass/fail/skip counts, failure tracebacks, and slowest tests.
- Capture both streams with `set -o pipefail; tool 2>&1 | tee file.log | tail -n 40`, or redirect both to the log and inspect it afterward. Preserve the producer's exit status. Do not pipe a required long-running command into `head`: its early exit can terminate the producer through SIGPIPE. Use `head` only on an already saved log. Inspect existing logs instead of rerunning a command merely to recover omitted output.
- On success, do not load the full log. On failure, search or tail only the relevant failure section before widening the read. Parse JSON/JSONL reports for the required fields rather than dumping large profile records.
- Repeated `WARNING` records belong in the full raw log, not tool responses.
  Summarize them before returning output: count per logger/message category,
  one representative message per category, and the raw-log path. Address-only
  variants may share a display category; retain every original address in the
  raw log. Surface new categories, errors, tracebacks and final status. Do not
  disable warning collection or use this display grouping as proof evidence.
- Prefer scoped `git diff --stat`, changed-path filters, and narrow file ranges over dumping the shared worktree or large inventories.
- Output reduction must never suppress diagnostics, skip checks, weaken gates, or replace exact test evidence. Optimize noisy test/tool output when encountered without concealing actionable information.
- For fail-fast batched checks, report which batches actually ran; the first failing batch's count is not a repository total. Use `make ty-all PYTHON=./.venv/bin/python` for the configured whole-scope audit, state its scope, and separate static diagnostics from failing pytest counts.

### Progress And Checkpoints

- Record plan-step start, end and elapsed time from actual observations; distinguish
  active work, waiting and overlapping agent time. Do not invent timestamps.
- Give progress percentages only with a stated denominator and verified completed
  acceptance items. State uncertainty in estimates instead of repeating an
  unsupported finish time. Focused passing tests are not a green full suite.
- At a user-authorized commit/push checkpoint, include requested concurrent work,
  preserve other edits, exclude temporary artifacts, and verify push completion.
  A checkpoint is not whole-goal completion; record unresolved failures explicitly.

### Context / Compaction Handoff

For shorter displayed paths, use `tools/dev/compact_paths.py` on saved logs;
`--legend` explains the aliases (see also Token-Efficient Command Output).
Keep canonical paths in commands, source, raw logs and proof receipts. Do not
rename modules just to shorten a report.

Before compaction, create a minimal handoff for the next agent.

Keep only:

- current objective
- non-obvious settled decisions/invariants
- current state
- next 3–6 actions
- active blockers/risks
- files needed for those actions

Do not retain information that can be cheaply rediscovered from the repo.

Delete:

- investigation/history/rejected approaches
- completed commands, logs, tool output
- line numbers and Makefile locations
- constructor/signature details unless currently blocking
- completed test-case inventories
- unrelated/future defects
- duplicated information already in PLAN/PROGRESS
- long path repetitions

Use path aliases when useful.

Completed work: one line per logical milestone.

Relevant files: maximum 8 entries.

Hard limit: 500 words. If the draft exceeds 500 words, rewrite it before compaction.

For every retained fact ask:
"Would the next agent likely make a wrong implementation decision without this?"
If not, omit it.

Do not preserve commands or exact locations solely to save the next agent a grep/search.

### Native Build And Source Controls

When source/native incoherence is suspected, first compare the affected regression
in an isolated, coherent source process; do not infer the cause from timestamps
or from the absence of a directly edited line. Rebuild the evidenced dependency
closure, and record why a broader rebuild is needed. Source tests do not replace
native acceptance. A source-control runner must identify the bytes it executes,
not merely hash a file after loading a potentially cached representation.

Batch builds must retain per-module source, compiler/configuration and artifact
identities; a shared last-build pointer is not a cohort receipt. Before activation,
check that sources still match, preserve the previous artifacts, and stage the
replacement with rollback under the shared lock. Sequential overwrites are not
an atomic cohort installation. On disk exhaustion, reclaim only completed,
reproducible task-owned intermediates and rerun failed jobs; preserve logs,
acceptance evidence and rollback data. Track unresolved failures in
[known issues](known-issues.md).
