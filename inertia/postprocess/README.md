# Postprocess

The existing cleanup modules live here; `optimization/` retains its existing
namespace layout. This move preserves the algorithms and proof requirements.
Private tests move into `tests/postprocess/`. Historical module paths alias
these owners.

Root postprocess stage helpers remain in the historical platform package until
their move. Cleanup consumes proven facts and does not recover semantics.

## Long segmented-access offsets

The carrier cleanup (`optimization/trivial_copy.py`,
`prune_adjacent_temporary_copy_assignments_8616`) ends by naming long
segmented-access offsets (`optimization/local_declarations.py`,
`name_long_segmented_access_offsets_8616`): a pure `SEG_U*` offset that renders
at or over 120 characters moves into a temporary assigned in the statement
right before its assignment. The runtime segment macros repeat every argument
inside their body, and MS C 5.1 refuses one of about 250 characters with
`C1056`. An offset stays in place with a typed refusal when it is not pure or
when its assignment makes a call, writes (an increment or a decrement),
evaluates a conditional operator or holds a nested assignment; every candidate
is counted in the typed `SegmentOffsetNamingStats8616` account published on
the codegen.

The naming must stay the last C-AST step of both the postprocess stage and the
emission-time cleanup: both regenerate the tree, and a naming placed earlier in
the pipeline is undone before the C is emitted.

Tail validation (`inertia/validation/tail_validation.py`) accepts a named store
without trusting the pass. It derives its own index from the tree at every
collect: a temporary that the preceding statement defines exactly once from a
pure expression that does not read the temporary itself is transparent for its
reader alone, and only when the reader makes no call, writes nothing and
evaluates no conditional operator.
