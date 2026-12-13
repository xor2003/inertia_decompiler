"""Accepted scalar interfaces survive existing worker transport boundaries."""
import hashlib
import pickle
from dataclasses import replace
from types import SimpleNamespace

import pytest

from inertia.cli import cli_core
from inertia.cli.cache import DECOMPILATION_CACHE_SOURCE_FILES, _cache_source_digest
from inertia.cli.work_items import FunctionWorkExecutionOrigin8616, FunctionWorkResult
from inertia.lowering.scalar_interface_transport import current_scalar_interface_8616
from tests.lowering.test_scalar_interface_transport import _world

pytestmark = pytest.mark.decompiler


def _accepted(function):
    payload = 'typed acceptance fixture'
    digest = hashlib.sha256(payload.encode()).hexdigest()
    return FunctionWorkResult(1,'ok',payload,'',function,None,
                              validated_payload_hash=digest,gcc_checked_payload_hash=digest)


def test_fork_receipt_pickle_and_parent_import(tmp_path):
    project, function, _ = _world(tmp_path)
    result = cli_core._function_work_result_for_fork_ipc(_accepted(function))
    transported = pickle.loads(pickle.dumps(result))
    assert transported.function is None and transported.function_cfg is None
    assert transported.scalar_interface is not None
    cli_core._import_scalar_interface_8616(transported, project)
    assert current_scalar_interface_8616(project,function.addr) == transported.scalar_interface
    with pytest.raises(ValueError,match='stale'):
        cli_core._import_scalar_interface_8616(replace(transported,scalar_interface_generation='0'*64),project)
    with pytest.raises(ValueError,match='unaccepted'):
        cli_core._import_scalar_interface_8616(replace(transported,payload='changed'),project)


def test_functionless_result_cannot_export_address_zero(tmp_path):
    project, _, _ = _world(tmp_path)
    def unexpected_lookup(**kwargs):
        raise AssertionError('functionless result must not query address zero')
    project.kb.functions.function = unexpected_lookup
    result = cli_core._with_scalar_interface_8616(_accepted(None),project)
    assert result.scalar_interface is None


@pytest.mark.parametrize('stale',[False,True])
def test_direct_tuple_retains_exact_producer_generation(tmp_path,monkeypatch,stale):
    from tests.ir.source_module import load_source_module

    source_core = load_source_module("inertia.cli.cli_core")
    project,function,_ = _world(tmp_path)
    result = source_core._with_scalar_interface_8616(_accepted(function),project)
    assert result.scalar_interface is not None
    generation = '0'*64 if stale else _cache_source_digest(DECOMPILATION_CACHE_SOURCE_FILES)
    context = SimpleNamespace(func=function,direct_decompile_timeout=1,use_fork_for_direct=True,
                              _direct_blocks=1,_direct_bytes=1,
                              direct_decompile_job=lambda: ('ok','payload',None,1,1,0.0,
                                                           (result.scalar_interface,generation)))
    monkeypatch.setattr(source_core,'_run_with_timeout_in_fork',lambda fn,**kwargs:fn())
    consume = source_core._DirectAddrCliRun8616._phase_direct_probe_recovery_8616_part0_8616_b1
    if stale:
        with pytest.raises(ValueError,match='generation'):
            consume(context)
    else:
        assert consume(context) is None
        assert context.direct_scalar_interface == result.scalar_interface
        assert context.direct_scalar_generation == generation


def test_accepted_worker_interface_reaches_storage_bound_caller_without_callee(tmp_path):
    """Fresh caller projects keep accepted C kinds through physical VALUE storage."""
    from angr.analyses.decompiler.structured_codegen.c import CConstant, CFunctionCall
    from angr.sim_type import SimTypeShort

    from inertia.cli.project_evidence_transport import transfer_project_evidence_8616
    from inertia.lowering.callsite_prototype_declarations import _prototype_decl_8616
    from inertia.lowering.interprocedural_storage_contracts import (
        CallsiteStorageBinding8616,
        CallsiteStorageTrials8616,
        FunctionStorageResolution8616,
        FunctionStorageTrials8616,
        ProgramStorageResolution8616,
        StorageTrialRole8616,
        StorageTrialSignedness8616,
        StorageTrialStats8616,
        StorageTrialValueClass8616,
        StorageTrialVerdict8616,
    )
    from inertia.lowering.interprocedural_storage_transaction import apply_program_storage_resolution_8616
    from tests.lowering.test_x86_16_callsite_prototype_declarations import _Codegen, _summary
    from tests.lowering.test_x86_16_interprocedural_storage_prototype_application import _contract, _slot

    source, function, _ = _world(tmp_path)
    transported = pickle.loads(pickle.dumps(cli_core._function_work_result_for_fork_ipc(_accepted(function))))
    parent = SimpleNamespace(arch=source.arch, loader=source.loader)
    cli_core._import_scalar_interface_8616(transported, parent)
    caller = SimpleNamespace(arch=source.arch, loader=source.loader,
                             kb=SimpleNamespace(functions=SimpleNamespace(function=lambda **kwargs: None)))
    assert transfer_project_evidence_8616(parent, caller).scalar_interface_count == 1
    contract = replace(_contract(inputs=(_slot(
        StorageTrialRole8616.INPUT, 0, 2, StorageTrialSignedness8616.UNSIGNED,
        StorageTrialValueClass8616.VALUE, offset=4,
    ),)), callsites=(CallsiteStorageBinding8616(0x1000, 0x1010, (), (), 2),))
    stats = StorageTrialStats8616(1, 1, 1, 1)
    trials = FunctionStorageTrials8616(0x2000, True, (0x1010,), (
        CallsiteStorageTrials8616(0x1000, 0x2000, 0x1010, stack_delta=2),
    ))
    resolution = ProgramStorageResolution8616((trials,), (
        FunctionStorageResolution8616(0x2000, StorageTrialVerdict8616.ACCEPTED, contract, (), stats),
    ), ((0x2000,),), (1,), stats)
    assert apply_program_storage_resolution_8616(caller, resolution)
    codegen = _Codegen()
    codegen.project = caller
    word = SimTypeShort(False).with_arch(caller.arch)
    call = CFunctionCall('combine', None, [CConstant(1, word, codegen=codegen)], codegen=codegen)

    assert _prototype_decl_8616(caller, codegen, call, _summary(0x1010, arg_count=1),
                                'unsigned short') == 'int combine(short a0);'


@pytest.mark.parametrize(('from_cache', 'origin'), [
    (True, FunctionWorkExecutionOrigin8616.IN_PROCESS),
    (False, FunctionWorkExecutionOrigin8616.CLEAN_PROCESS),
    (True, FunctionWorkExecutionOrigin8616.CLEAN_PROCESS),
])
def test_transported_identity_does_not_publish_a_new_scalar_interface(tmp_path, from_cache, origin):
    """Transported identity metadata cannot authorize a new prototype export."""
    project, function, _ = _world(tmp_path)
    identity = SimpleNamespace(addr=function.addr, name='cached', project=project)
    cached = replace(_accepted(identity), from_cache=from_cache, execution_origin=origin,
                     scalar_interface_generation='unbound-generation')
    result = cli_core._with_scalar_interface_8616(cached, project)
    assert result.payload == cached.payload
    assert result.validated_payload_hash == cached.validated_payload_hash
    assert result.gcc_checked_payload_hash == cached.gcc_checked_payload_hash
    assert result.scalar_interface is None
    assert result.scalar_interface_generation is None


@pytest.mark.parametrize('stale', [False, True])
def test_cached_scalar_receipt_still_requires_current_generation(tmp_path, stale):
    """Cache provenance cannot bypass validation of a transported interface."""
    project, function, _ = _world(tmp_path)
    accepted = cli_core._with_scalar_interface_8616(_accepted(function), project)
    cached = replace(accepted, from_cache=True, function=None,
                     execution_origin=FunctionWorkExecutionOrigin8616.CLEAN_PROCESS)
    if stale:
        cached = replace(cached, scalar_interface_generation='0' * 64)
        with pytest.raises(ValueError, match='stale'):
            cli_core._with_scalar_interface_8616(cached, project)
    else:
        restored = cli_core._with_scalar_interface_8616(cached, project)
        assert restored.scalar_interface == accepted.scalar_interface


@pytest.mark.parametrize(('status', 'blocker', 'payload', 'kept'), [
    ('ok', None, 'typed acceptance fixture', True),
    ('validation_failed', None, 'typed acceptance fixture', False),
    ('empty', None, 'typed acceptance fixture', False),
    ('ok', 'blocked: changed behavior', 'typed acceptance fixture', False),
    ('ok', None, 'another lane accepted these bytes', False),
])
def test_direct_receipt_is_kept_only_for_the_accepted_result_bytes(tmp_path, status, blocker, payload, kept):
    """A receipt names payload bytes; a rejected candidate or other bytes drop it."""
    project, function, _ = _world(tmp_path)
    accepted = cli_core._with_scalar_interface_8616(_accepted(function), project)
    interface, generation = cli_core._retained_direct_receipt_8616(
        status, blocker, accepted.scalar_interface, accepted.scalar_interface_generation, payload)
    if kept:
        assert interface == accepted.scalar_interface
        assert generation == accepted.scalar_interface_generation
    else:
        assert interface is None and generation is None


def test_direct_receipt_is_not_fabricated_for_a_job_that_exported_none():
    interface, generation = cli_core._retained_direct_receipt_8616(
        'ok', None, None, '0' * 64, 'typed acceptance fixture')
    assert interface is None and generation is None


def test_substituted_lane_payload_crosses_the_worker_boundary_with_a_fresh_receipt(tmp_path):
    """A lane's accepted bytes replace a rejected candidate; the old receipt must not travel."""
    project, function, _ = _world(tmp_path)
    accepted = cli_core._with_scalar_interface_8616(_accepted(function), project)
    rejected = replace(accepted, status='validation_failed', failure_stage='stack_lowering')
    interface, generation = cli_core._retained_direct_receipt_8616(
        rejected.status, None, rejected.scalar_interface, rejected.scalar_interface_generation, rejected.payload)
    retained = replace(rejected, scalar_interface=interface, scalar_interface_generation=generation)
    payload = 'binary evidence recovery accepted these bytes'
    digest = hashlib.sha256(payload.encode()).hexdigest()
    substituted = replace(retained, status='ok', payload=payload,
                          validated_payload_hash=digest, gcc_checked_payload_hash=digest)
    with pytest.raises(ValueError, match='unaccepted or stale scalar interface result'):
        cli_core._with_scalar_interface_8616(replace(substituted, scalar_interface=accepted.scalar_interface,
                                                     scalar_interface_generation=accepted.scalar_interface_generation), project)
    result = cli_core._with_scalar_interface_8616(substituted, project)
    assert result.scalar_interface.payload_sha256 == digest
    assert result.scalar_interface_generation == _cache_source_digest(DECOMPILATION_CACHE_SOURCE_FILES)
