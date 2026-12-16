"""Freeze declared requests independently of child result and companion files."""
import hashlib
import json

import pytest

from tests.cli.test_real16_declared_entry_loading import loaded_entry as loaded_entry
from tests.ir.test_declared_entry_scoped_view import native_scope as native_scope
from tools.compiler_toolchain import conditional_case_request as owner
from tools.compiler_toolchain.compiler_profile import FrozenCompilerContext

pytestmark = pytest.mark.decompiler


@pytest.fixture
def request_args(loaded_entry, monkeypatch):
    project, _ = loaded_entry
    context = FrozenCompilerContext('test', 'small', '/test', '/evidence', 'a'*64, 'b'*64)
    monkeypatch.setattr(FrozenCompilerContext, 'resolve', lambda self: None)
    return {'binary_path': project.loader.main_object.binary,
            'declaration_path': project._inertia_real16_declared_input_path_8616,
            'compiler_context': context, 'observations': b'{"expected_exit_code":255}'}


def _request(arguments):
    from pathlib import Path
    return owner.prepare_conditional_case_request(**{**arguments, 'binary_path': Path(arguments['binary_path'])})


def test_native_request_freezes_explicit_entry_project_and_exact_documents(request_args):
    result = _request(request_args)
    assert result.status is owner.ConditionalCaseRequestStatus.READY
    prepared = result.prepared
    assert prepared is not None and prepared.inputs_current()
    contract = prepared.contract
    document = json.loads(prepared.declaration_path.read_bytes())
    spec = document['function_entries'][0]
    assert contract.entry.address == (spec['entry_segment'] << 4) + spec['entry_offset']
    assert json.loads(contract.declarations[0][1]) == spec
    assert contract.observations == request_args['observations']
    assert contract.compiler_context is request_args['compiler_context']
    assert contract.mapped_base == prepared.project.loader.main_object.mapped_base
    assert all(target.name == target.emitted_name for target in contract.selected)
    assert contract.image_sha256 == hashlib.sha256(prepared.binary_path.read_bytes()).hexdigest()


@pytest.mark.parametrize('damage', ['binary', 'declaration'])
def test_later_input_mutation_invalidates_prepared_request(request_args, damage):
    prepared = _request(request_args).prepared
    assert prepared is not None
    path = prepared.binary_path if damage == 'binary' else prepared.declaration_path
    path.write_bytes(path.read_bytes() + b' ')
    assert not prepared.inputs_current()


def test_environment_only_request_preserves_ordinary_route(request_args):
    path = request_args['declaration_path']
    doc = json.loads(path.read_bytes())
    del doc['function_entries']
    path.write_text(json.dumps(doc))
    assert _request(request_args).status is owner.ConditionalCaseRequestStatus.NO_FUNCTION_ENTRY


def test_multiple_explicit_roots_refuse_incomplete_closure(request_args, loaded_entry):
    project, _ = loaded_entry
    path = request_args['declaration_path']
    doc = json.loads(path.read_bytes())
    second = dict(doc['function_entries'][0])
    second['entry_offset'] += 1
    second['range_start'] += 1
    second['native_sha256'] = hashlib.sha256(bytes(project.loader.memory.load(
        second['range_start'], second['range_end']-second['range_start']))).hexdigest()
    doc['function_entries'].append(second)
    path.write_text(json.dumps(doc))
    result = _request(request_args)
    assert result.status is owner.ConditionalCaseRequestStatus.CLOSURE_REFUSED
    assert result.prepared is None
    assert 'pending_heads=[0x1021]' in result.detail


def test_multiple_explicit_roots_are_prepared_when_closure_is_complete(request_args, loaded_entry):
    project, _ = loaded_entry
    path = request_args['declaration_path']
    doc = json.loads(path.read_bytes())
    second = dict(doc['function_entries'][0])
    second['range_start'] = 0x1070
    second['range_end'] = 0x1071
    second['entry_offset'] = second['range_start'] - (second['entry_segment'] << 4)
    native = bytes(project.loader.memory.load(second['range_start'], 1))
    assert native == b'\xc3'
    second['native_sha256'] = hashlib.sha256(native).hexdigest()
    doc['function_entries'].append(second)
    path.write_text(json.dumps(doc))

    result = _request(request_args)
    assert result.status is owner.ConditionalCaseRequestStatus.READY
    prepared = result.prepared
    assert prepared is not None and prepared.inputs_current()
    assert tuple(target.address for target in prepared.contract.selected) == (0x1020, 0x1070)


def test_changed_declaration_during_project_load_refuses(request_args, monkeypatch):
    original = owner._build_project

    def changing(*args, **kwargs):
        project = original(*args, **kwargs)
        path = request_args['declaration_path']
        path.write_bytes(path.read_bytes() + b' ')
        return project

    monkeypatch.setattr(owner, '_build_project', changing)
    assert _request(request_args).status is owner.ConditionalCaseRequestStatus.INPUT_CHANGED


def test_request_freezes_the_open_indirect_sites_of_a_closed_direct_closure(request_args, monkeypatch):
    """A register CALL is the function lane's obligation: the request proceeds and keeps the sites."""
    from inertia.cli.declared_function_discovery import (
        DeclaredDiscoveryStatus8616,
        DeclaredFunctionDiscovery8616,
    )

    ready = _request(request_args).prepared
    assert ready is not None
    assert ready.open_indirect_callsites == ()
    entry = ready.contract.entry.address
    discovery = DeclaredFunctionDiscovery8616(
        DeclaredDiscoveryStatus8616.CLOSED_WITH_INDIRECT_CALLS,
        tuple(address for address, _ in ready.contract.declarations),
        tuple(target.address for target in ready.contract.selected),
        (), (), (), ((entry, 0x2000),),
    )
    monkeypatch.setattr(owner, 'discover_declared_function_closure_8616', lambda project: discovery)

    result = _request(request_args)

    assert result.status is owner.ConditionalCaseRequestStatus.READY
    assert result.prepared is not None
    assert result.prepared.open_indirect_callsites == ((entry, 0x2000),)
