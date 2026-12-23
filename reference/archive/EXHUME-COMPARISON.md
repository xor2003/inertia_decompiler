# Exhume vs our stack — capability comparison

Date: 2026-11-17. Source: github.com/abedegno/Exhume (MIT), tools/ + skills/ + runtime/ + docs/ reviewed.

Exhume = byte-matching decompilation toolkit (from Ultima Underworld II): write C/asm
that the ORIGINAL Borland toolchain rebuilds into a byte-identical EXE, then make it
readable, then port natively. Pipeline: fingerprint → map → match → verify → merge →
link(byte-identical) → gate → readability → modding build → port + verify.
Profiles: borland-tc101 (DOS), armcc5, ti-c2000 (firmware — out of our scope).

Our stack:

- `~/vextest` — Inertia evidence-driven decompiler (IR→alias→widening→types→
  structuring→rewrite→tail validation) + tools/dosunit (SSA/Z3 compare engine +
  concrete vector execution via kvikdos) + tools/comparator (fleet orchestration:
  catalogs, per-compiler CFG regions, verdict accounting) + tools/compiler_toolchain
  (MS C 5.1/6, BC 3.1 profiles, frozen fingerprints) + tools/compiler_id, ada_script.
- `~/mzretools` — MZ exe tools: mzhdr, mzmap (routine/var mapping), mzdiff
  (layout-tolerant instruction compare), mzsig/mzdup (signatures + cross-exe dupes),
  mzptr (pointer-literal scan), lst2asm/lstmerge/reasm_clean, dosbuild*.sh.
- `~/masm2c` — MASM/IDA listing → C++ translator, m2c runtime (instruction-semantics
  dispatch), lift.py → readable `*_lifted.cpp`, .seg metadata, asmTests/qemu checks.
- `~/inertia_player/libdosbox` — DOSBox-Staging as library: deterministic runs,
  gdb server, frame dumps (framecmp.py), mz_dump_pair.py, live m2c::m memory view.
- `~/kvikdos` — KVM-based DOS runner for the original toolchain (compile+link+run),
  faster than Exhume's emu2/js-dos; also carries ALINK source.

## Covered — we have equivalents (or better)

| Exhume | Ours |
|---|---|
| dosrun.mjs headless toolchain runner | kvikdos (KVM, faster) + compiler_toolchain profiles |
| fingerprint.py toolchain ID | compiler_id, mzsig/fingerprint.sh, omf_pat signatures |
| exediff.py | mzdiff (layout-tolerant; stronger), compare.py |
| unlzexe.py | inertia/frontend packed_mz.py (exepack, pklite) |
| addrscan.py pointer-literal scan | mzptr |
| kin.py cross-exe function match | mzdup (signature edit-distance); kin also maps to kin's source files |
| asmgen.py asm drafts | lst2asm/lstmerge/reasm_clean/extract_routines; masm2c for asm→C |
| map stage (doslist/locate/anchors/callgraphs) | mzmap, ada_script analyzer, COD sidecars, analysis.db; sibling.py symbol-build trick is cheap to copy |
| pngdiff.py screenshot bisect | framecmp.py (better: alignment modes) |
| rungame.mjs boot/screenshot/memsearch | libdosbox det mode, mz_dump_pair.py, gdb server |
| buildd.py agent build queue | batch_decompile_scheduler, decompile_process_budget |
| asm2c.py hand-asm→C static recompiler | masm2c (different shape: runtime-bound C++, not free C) |
| semantic checking | AHEAD: dosunit SSA/Z3 transition_system_equal + tail validation + comparator — Exhume only masks bytes |

## Real gaps (ranked for the F-14/F-15 mission)

1. **Byte-identical link stage** — biggest miss. Exhume requires zero differing
   bytes in the final EXE: TLINK link order, OMF segment order/classes, alignment,
   VROOMM overlay tables, library order. Tooling: context_omf.py (57K OMF parser),
   omf.py, fixups.py (FIXUPP records), omfclass.py, align.py, segmap.py,
   near_entries.py, resident_cs_raw.py, code_frame_*, exediff.py.
   We HAVE a linker (kvikdos/alink source) — missing is the link-recipe solver/
   auditor: which objects in which order reproduces the retail layout + OMF
   segdef/fixup audit + final-image diff with relocations applied.
   Our stated goal is instruction-level-identical (mzdiff tolerates layout);
   byte-identical additionally catches data-seg order, relocation and layout bugs.
   Philosophy decision needed: is byte-identical F.EXE in scope?
   VROOMM = Borland overlay manager (BC++ 3.x): embedded overlay table + resident
   stub vectors (FBOV) swapping code segments on demand. Borland-specific — F-14
   uses different overlay tech; only relevant if a Borland binary is targeted.

2. **match.py + verify.py fixup-mask audit** — compile one source→OBJ, compare
   function bytes masking only true OMF fixup positions; verify.py (59K) audits
   every masked byte is a relocation (anti-cheat). We compare post-link extents;
   no pre-link object scoring, no mask-legitimacy audit.

3. **Readability pass** — declinv, structrec, headergen (70K), rawoffsets,
   accessors, buildwarn, comments, movecheck, namespace, syncnames: verified
   readability transforms on a byte-stable hand-maintained tree (shared headers,
   struct reconciliation, offset→accessor macros, comment-only-change proofs).
   Nothing equivalent for fsrc/F14-type trees (Inertia postprocess is generated-C
   world, different problem).

4. **Routine-level differential fuzzing + test vectors** — fuzzasm.py +
   fuzzhost.c, vectors.py, bounded_cpu.py/contract.py: run original routine bytes
   in Unicorn on seeded edge+random inputs, run rebuilt/ported code on same inputs,
   diff all regs+flags+changed memory in declared regions. NOT coverage-guided —
   seeded deterministic sampling; --coverage only emits profraw for coverage.py.
   vectors.py exports golden input→output CSVs.
   → DECISION: borrow into dosunit as `gen-vectors --strategy fuzz` on top of
   existing record_oracle/compare_vectors kvikdos machinery. dosunit already has
   the architecture; missing was input generation at scale. Implementation added
   2026-11-17 in tools/dosunit/catalog/generate.py (FUZZ_CHANNELS etc.).

5. **Native-port stack** — runtime/: portable.h, compat.h Borland headers, SDL3
   platform API, paragraph map + far heap, EMS, VGA, Borland libc stand-in, AIL
   sound. Plus portcheck/portbuild/portstubs, widths.py/intaudit.py (int-width
   promotion audit), layoutcheck.py (struct layout vs Turbo C). Our model =
   translated code inside libdosbox (emulated env — heavier but more faithful),
   or m2c runtime. If a native (non-emulated) F-14 player is a goal, the entire
   portability runtime + audit tools are missing.

6. **Record/replay golden sessions** — replay.py/golden.py/replaydos.mjs + in-runtime
   record/replay harness + blackbox: record input streams in DOS, replay in port,
   compare game state + screen at checkpoints. We have det runs + frame dumps +
   framecmp + mem-dump pairs — similar evidence, no structured input record/replay
   protocol. Partial.

7. **emu2-trace.patch dynamic evidence** — patched emulator recording per-function
   call/read/write sets, address-use tracking, code coverage, for translation
   checking. libdosbox is instrumentable + SimOS + ada_script emulation_analyzer
   exist, but no packaged per-function RW-set tracer. Partial-miss.

8. **Modding build** (modding.py + addrscan layout audit) — byte-stable EXE while
   growing overlays/resident files. Depends on gap 1. Missing.

9. **Whole-tree one-command gate** (gate.py + Makefile template + sources.py/
   srcdeps.py + repocheck.py + hooks) — we have make quality-*/test-pipeline for
   the decompiler; no packaged per-project "prove the whole reconstructed tree"
   gate including link.

10. Misc: citemplates/ci-assets encrypted CI, package/icons/web/audio/ROM/setting/
    enhance checks — port release polish, low value. Per-stage skills + orchestrate
    + carry-forward — we have rules/AGENTS docs instead.

## dosunit ↔ fuzzasm relationship (for the borrow)

- dosunit IS the engine: compare/ has compare_ssa_documents (Z3, proves for ALL
  inputs when it closes); runtime/ has record_oracle/compare_vectors executing real
  bytes via kvikdos (concrete, sampled — same tier as fuzzasm).
- tools/comparator is the orchestrator: catalogs which pairs get compared, verdict
  accounting, conditional premises. Owns no semantics.
- fuzzasm adds only: (a) randomized+edge input generation at scale, (b) changed-byte
  memory diff inside declared regions, (c) counterexample ergonomics (seed-printed,
  reproducible).
- Borrowed design (MIT): EDGE16 set, per-function RNG seed^crc32(function_id),
  flags fuzzing with TF/NT/IOPL clear + bit1/IF set, sp never fuzzed, edge-phase
  then random-phase coverage.
- DONE (generic): `gen-vectors --strategy fuzz` in tools/dosunit + 10 tests.
- DONE (F-14): project-side `f14src/dosunit/fuzz_f14.py` expands every declared
  vector into seeded edge+random arg/reg/flag variants (patches/observe/
  check_regs preserved) and replays via f14unit → replay-real16. Whole-corpus
  run: 23,372 vectors, DIFF 7,171 / INCOMPLETE 5,266; 3-control classification
  pass separates real divergences from garbage-register/flag artifacts
  (`doaaa` 20/20 confirmed real). Report: `f14src/dosunit/FUZZ_REPORT.md`.
- Lesson fuzzasm doesn't cover: fuzzed GPRs inject out-of-domain pointers —
  DIFFs need a control replay before counting as real bugs.

## Bottom line

- Function-level reconstruction (F-14 mission): parity or ahead — kvikdos, mzdiff,
  Z3 proofs, tail validation are stronger evidence than byte masking. Steal #4
  (fuzz, done) and #2 (fixup-mask audit).
- Byte-identical EXE: gap #1 is a whole missing layer; scope decision required.
- Native port: gaps #5/#6 entirely unbuilt; libdosbox is our alternative answer.
