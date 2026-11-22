# Scope of upstream validation

This directory bundles the Codefactory instructions for use by agents working on this project. Its upstream synthetic reservation experiment is not part of the decompiler's runtime or test suite.

The upstream [validation report](https://github.com/xor2003/codefactory/blob/6abdb7adea14c4a8a1b0b491805b45cbc352a874/docs/VALIDATION.md) identifies the tested candidates, negative controls, independent skill trials and limitations. Those results do not establish correctness or performance of this project. Use its own source-bound regressions and acceptance gates for each change.

Required operating guidance is local. This optional provenance link is not a dependency for running the workflow. This file is a local integration note; all other bundled upstream guidance files are copied unchanged and listed in ORIGIN.json.

## Local application, 2026-11-15

The applied integration was exercised in the working checkout with Python 3.15.1 and the production Cython modules enabled. The compiler-toolchain suite passed 521 tests. The architecture and import-attestation suites passed 416 tests; their full-project cleanliness test failed with 88 remaining findings. These are scoped results for that source snapshot, not a permanently green repository status.

The repair removed 762 false positives on genuine `typing.TypeVar` and `typing.TypeAliasType` declarations while retaining rejection controls for ordinary assignments and misleading/rebound factories. Source inspection no longer tries to decode a native extension as Python. Native-mode regressions use real configuration/source inputs and observable calls between modules; cache tests isolate package discovery from unrelated working-tree edits. One stale compiled test artifact was preserved outside the test tree so it no longer shadows newer test source.

Scoped Ruff/type-ratchet and MyPy checks passed for the changed checker; MyPy's configured target excludes the test modules. Startup, agent-context, component-catalog and ownership checks passed. The full `quality-hard` gate still fails on broader Ruff findings, and scoped Pyright reports an existing `object` return contract at the unchanged checker entry point. No full-project acceptance, semantic decompilation improvement, DOS execution proof or production reliability result is claimed.

An eight-pair, alternating measurement on unchanged source with a shared warm parse cache measured the assignment rule at median 0.083 seconds before and 0.125 seconds after the repair. Correct classification has a measured cost; this is not a speedup or a whole-decompiler performance result. Full commands, failed attempts, source identities and measurements are retained in the local application audit rather than bundled as upstream evidence.
