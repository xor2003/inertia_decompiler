# Function Failure Diagnostics

Purpose: make the first unresolved causal failure of a decompile run — and its
dependency chain — visible without re-running under a debugger or profiling.

Owner: `inertia/cli/failure_diagnostics.py` (CLI/fallback/reporting layer).
It serializes producer-owned typed data only; it never recomputes proofs, never
parses rendered C/asm, and never infers causes from message substrings.

## Invocation

```bash
./.venv/bin/python ./decompile.py ./SORTDEMO.EXE \
    --diagnostics-report .cache/diagnostics/report.json
```

Without the flag, collection still happens: when at least one work item
recorded a diagnostic, the report is retained at
`.cache/inertia-diagnostics/run-<pid>.json` and a bounded `[diagnostics]`
summary prints to stderr. A run with no recorded work items writes nothing; resolved records are also retained. Overhead is O(1)
per work item with a bounded record cap; detailed tracing (telemetry spans)
remains separately opt-in.

Each record carries a typed `verdict`: `resolved` (completed ok/passed),
`unresolved` (failed, timed out, or carrying a terminal failure), or
`skipped` (an intentional non-attempt — legacy `skipped`/`excluded` statuses
normalized at the record boundary). A skipped function is never counted as
resolved, and a skipped result that still carries a terminal failure stays
`unresolved` — failures cannot disappear behind a non-attempt status.

## What the report contains

- `summary` — function count, status counts, unresolved and skipped counts,
  `same_family_retry_stops`, `from_cache` count, elapsed stats, dropped records.
- `first_unresolved` — the earliest record (by work order) whose verdict is
  `unresolved`. Resolved fallback attempts are kept in `resolved`, skipped
  non-attempts in `skipped`; neither masks this.
- `failures` / `resolved` / `skipped` — every record with:
  - `verdict` — the typed `resolved`/`unresolved`/`skipped` classification,
    plus `record_id` (process-unique) used for transport dedup;
  - `status`, `failure_stage`, `elapsed_s`, `from_cache`, retry/fallback counts
    and `fallback_family_labels` (successful fallback attempts stay visible),
    `execution_origin`, `tail_validation_status`.
  - `terminal` — the typed `TerminalDecompileFailure8616` message/layer/
    function_addr, preserved whole.
  - `details` — the producer's opaque detail payload, JSON-serialized losslessly
    (enums, mappings, sequences, producer `to_dict`/`to_record` contracts).
  - `chain` — dependency edges extracted from known detail keys (e.g.
    `call_preservations`, `obligations`) with `kind` labels such as
    `terminal`/`callsite`/`obligation`, so root cause is distinguished from
    downstream refusals by order and edge type — not by string matching.
  - `missing_diagnostics` — explicit list of producer fields that were absent.
    Missing data is reported, never guessed.
- `producer_field_contract` — the `_EXPECTED_PRODUCER_FIELDS_8616` list naming
  each detail key the IR/call-proof producers could emit but do not today.
- `provenance` — the actually-loaded module provenance (loader kind, origin,
  sha256) for the modules on the decompile path. `source_correspondence` is
  `interpreted` for source-loaded modules (the loaded file *is* the source)
  and `unknown_no_build_receipt` for extension modules — a loaded `.so` hash
  alone cannot prove it matches current source without a deployed
  `build_cython_vex` schema-1 receipt, and staleness is never inferred from
  mtimes.
- `tail_validation_modes` — distinct validation modes from the tail snapshot
  sections. `helper_model` marks name-selected runtime-model evidence; it is
  labeled, never presented as unconditional binary validation.

## Worker transport

`FunctionWorkResult` carries a `diagnostics_records` tuple. `_finalize_work_result_8616`
attaches the encoded record it just produced, so every finalized result
transports its own diagnostics on every lane automatically:

- **fork lane** — the field survives `run_with_timeout_in_fork`'s pickle
  boundary (each record has a process-unique `record_id`; `merge` dedupes).
- **shared/fork futures** — same field, same merge.
- **serial clean worker JSON** — the worker embeds `failure_diagnostics` in
  the result record; `_read_serial_clean_worker_result_8616` both imports
  them and restores `diagnostics_records` on the rebuilt result.

`merge_result_diagnostics_8616` runs at the single emit funnel
(`_emit_function_result`, before and after emission acceptance). A result
reaching the parent with no attached records was never recorded anywhere —
parent-built `timeout`/`error` results from expired futures are recorded
there with the fields the parent can see, and `missing_diagnostics` names the
rest honestly.

Typed data (`record_id`, `tail_validation_modes`, `details`) survives the
JSON and pickle boundaries unchanged.

## Reading observed failures against the report

- `SCOPE_UNBOUND` masking an expired admission → the `admission` detail key is
  in `missing_diagnostics` until producers emit it; the terminal record still
  carries the typed refusal.
- `helper_evidence` consumed as full call effects → `evidence_received` /
  `callee` keys name the missing producer fields.
- nine `call_stack_input` sites on one earlier call → `chain` shows the shared
  upstream callsite edge; `first_unresolved` points at the root.
- stale `test.so` masking edited source → `provenance` shows the executed
  module kind/origin/hash.

## Declared selector evidence

Both the scoped CFG refusal and retained non-proof include the selector
obligations, work counters and intermediate callsites when a selector
receipt exists. The focused `tools.dev.repro_entry_projection` command
uses the same projection. Compare the following fields for the same EXE
and declaration.

- `selector_scoped_callsites` identifies intermediate records by address.
  A refused selector cannot publish these as admitted `call_preservations`.
- `deadline.selector_budget_obligations` lists actual exhaustion kinds.
  Check `work_units` and `shared_work_units` inside `deadline`. An empty
  list can accompany a semantic refusal. Different processes may consume
  different amounts of shared work.
- A refused block-head fetch can carry `incoming_cs` on its obligation.
  Each pair contains the predecessor address and its exit CS value.
  A null selector is unknown. Only visited predecessors are listed.
  Use these edges to locate the upstream loss of evidence. No edge is
  pruned and no missing selector is filled from another path.

## Remaining reporting gaps

Other refusal paths can still lack `obligations`, `admission`, `deadline`,
`callee`, `scope_consumed` or `evidence_received`. The report identifies
missing fields in `missing_diagnostics`. Deadline/timeout records without
a `deadline` detail key report `deadline_exhaustion_detail` as missing.

## Native deployment

Deployed (r157, Cython 3.3.1): `work_items`, `cli_arg_parser` and `cli_core`
were rebuilt with the pinned cohort directives (`language_level=3`,
`infer_types=True`, `binding=True`, `gcc -O2 -w -pipe`) and replaced atomically
under `.cache/devin-r76/cpu.lock` after the confirmed Cython 3.3.0
miscompilation. Build receipts and deployed-hash verification live in
`.cache/devin-r156/cli-native/` (`manifest.json`); dependency declarations pin
`Cython>=3.3.1,<4`. The owner module `inertia.cli.failure_diagnostics` remains
interpreted — Cython crashes on it internally (`ClosureScope` bug), and the
compiled `cli_core` imports the `.py` source without issue. A controlled
failure through the deployed `merge_result_diagnostics_8616` →
`emit_failure_diagnostics_8616` path produced the bounded stderr summary and
retained JSON report (evidence: `verify-native.log`,
`r157-deployed-tests.log` — 22 passed, rc=0). Ordinary end-to-end CLI
reporting awaits the full SIMPLE run after the semantic cohort deploys.
