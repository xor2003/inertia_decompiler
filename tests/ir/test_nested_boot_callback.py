"""Check boot return reconstruction across a conditional near callback."""

import pytest

from inertia.ir import real16_boot_return as returns
from inertia.ir.native_import_surface_cache import native_import_request_8616
from inertia.ir.real16_invocation_domain import (
    DeclaredFunctionEntryLink8616,
    prove_real16_declared_function_entry_domain_8616,
)
from tests.ir.test_declared_function_entry_domain import _recompute
from tests.ir.test_forward_declared_call_scope import _forward_world

pytestmark = pytest.mark.decompiler


@pytest.mark.parametrize("base", [0x7E, 0xAE], ids=["declared", "unknown"])
def test_conditional_callback_return(base: int) -> None:
    """Reconstruct only the native call whose target word is declared at SS:0080."""
    # Save SS into ES. Unknown AX can bypass the indirect call to the shared RET.
    helper = bytes.fromhex("16 07 bb") + base.to_bytes(2, "little") + bytes.fromhex("85c0 7404 26ff5702 c3")
    project, boot, artifact, boundary, resolver, admission = _forward_world(
        caller_bytes=bytes.fromhex("e80d00 e82a00 c3"), helper_bytes=helper,
    )
    with native_import_request_8616():
        parent = prove_real16_declared_function_entry_domain_8616(
            project, DeclaredFunctionEntryLink8616(admission, artifact, boundary),
            0x1040, boot=boot, boot_recompute=_recompute,
        )
        assert parent.complete, (parent.failure, parent.refusal_site)
        link = returns._descend(project, parent, artifact, boundary, resolver)
        assert link is not None
        from inertia.ir import entry_domain_call_preservation as owner

        scope = returns._derive(project, link, 0x1050, ())
        assert scope is not None
        coverage = owner._scoped_callee_coverage_8616(project, link.callee_artifact, link.callee_boundary, scope)
        assert coverage is not None
        assert coverage.failure is None, (owner.__file__, coverage.failure)
        failure, projection = coverage.validated_projection_for(scope)
        assert failure is None and projection is not None, (failure, type(coverage.scoped_view))
        assert not coverage.complete_for(None)
        terminal = returns.prove_nested_boot_return_8616(project, link, resolver)
        if base != 0x7E:
            assert terminal is None
            return
        assert terminal is not None and terminal.complete
        assert terminal.callsite_addr == 0x105D
        assert isinstance(terminal.call_preservations, tuple)
        (proof,) = terminal.call_preservations
        from inertia.semantics.scoped_near_memory_target import ScopedNearMemoryTarget8616

        assert proof.callsite_addr == 0x1059
        target = proof.indirect_target
        assert isinstance(target, ScopedNearMemoryTarget8616)
        assert target.complete_for(target.scope)
        assert (target.selector, target.offset, target.target_addr) == (0x100, 0x70, 0x1070)
        assert dict(target.scope.callsite_call_state)["ip"] == 0x70
        record = returns._record(project, link, terminal, resolver)
        assert record is not None and record.complete_for(record.required_scope)
        following = prove_real16_declared_function_entry_domain_8616(
            project, DeclaredFunctionEntryLink8616(admission, artifact, boundary),
            0x1043, boot=boot, boot_recompute=_recompute, entry_call_preservations=(record,),
        )
        assert following.complete, (following.failure, following.refusal_site)
        project.loader.memory.store(0x1070, b"\xf4")
        assert not terminal.complete
