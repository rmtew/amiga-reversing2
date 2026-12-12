"""Component assembly is not a disk-placement or renderer-regression claim."""

import shutil
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.disasm.disk_set import DiskSet
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import ROOT, real_server, fresh_server, nominal_pair_metadata
from tests.restore_workflow.run import Session
from tests.test_disk_set import fixture


@pytest.mark.parametrize('change', ['omitted_tail', 'changed_origin'])
def test_component_assembly_rejects_missing_coverage_or_changed_origin(tmp_path, change, monkeypatch):
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    from amiga_reversing.disasm.source_package import build_source_package

    monkeypatch.setenv('AMIGA_C_BACKEND_DLL_ROOT', str(ROOT))
    text = ' SECTION code,code\n ORG $1000\n move.l #tail,d0\n rts\ntail:\n dc.w $abcd\n'
    data, _ = assemble_platform_source_text_with_c_backend('amiga-raw', text, project_root=ROOT)
    project, directory, paths, _ = fixture(tmp_path, main_data=data, main_text=text, return_offset=6)
    plan = DiskSet.load(directory, project_root=project)
    values, _, _ = plan.recover(paths)
    changed = text.replace(' dc.w $abcd\n', '') if change == 'omitted_tail' else text.replace('$1000', '$2000')
    package = build_source_package({'source_text':changed,'filename':'main.s','target':'main',
        'assembler_profile':'vasm','metadata_hash':'0'*64,'target_identity_sha256':plan.members['main']['sha256']}, [], 256)
    output = tmp_path/'component'; output.mkdir()
    with pytest.raises(ValueError, match='member assembly differs'):
        plan._assemble_members(output, values, {'main'}, vasm=ROOT/'tools/vasmm68k_mot.exe', owner_package=package)


def test_pinned_restart_requires_bytes_and_explicit_relocated_admission(tmp_path):
    root = Path(tempfile.mkdtemp(prefix='pinned_relocate_', dir=ROOT/'targets')); root.rmdir()
    try:
        _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name)
        f={'root':root,'target':root.name}
        with real_server() as origin:
            c=Session(origin,f)
            admitted=c.call('state',migrate_current_definitions=True,media_paths=paths)
            pinned=c.call('state',input_authority='sealed_media_tool_v1',expected_revision=admitted['revision'])
        relocated={}
        for name,path in paths.items():
            replacement=tmp_path/(name+'.relocated')
            Path(path).rename(replacement)
            relocated[name]=str(replacement)
        with fresh_server() as (origin,_):
            c=Session(origin,f)
            with pytest.raises(OperationRefusal): c.call('state')
            wrong=tmp_path/'wrong-custom'; data=Path(relocated['custom']).read_bytes()
            wrong.write_bytes(data[:-1]+bytes([data[-1]^1]))
            with pytest.raises(OperationRefusal):
                c.call('state',input_authority='sealed_media_tool_v1',expected_revision=pinned['revision'],
                    media_paths={**relocated,'custom':str(wrong)})
            # Re-admission of the approved identity is explicit; it is not
            # permission to adopt changed bytes or a new native engine.
            reapproved=c.call('state',input_authority='sealed_media_tool_v1',
                expected_revision=pinned['revision'],media_paths=relocated)
            assert reapproved['revision']==pinned['revision']
            assert c.call('inspect',member_id='main',source_offset=0,media_paths=relocated)['revision']==pinned['revision']
    finally:
        shutil.rmtree(root,ignore_errors=True)


def test_pinned_media_component_proof_normal_route(tmp_path, record_property):
    root = Path(tempfile.mkdtemp(prefix='component_proof_', dir=ROOT/'targets'))
    root.rmdir()
    try:
        text=' SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n rts\n'
        from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
        data,_=assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
        _, root, paths, _ = fixture(tmp_path, project_root=ROOT, target_name=root.name,
            main_data=data,main_text=text,return_offset=4,main_metadata=nominal_pair_metadata())
        original = {k: Path(v).read_bytes() for k, v in paths.items()}
        f = {'root': root, 'target': root.name}
        with real_server() as origin:
            c = Session(origin, f)
            base = c.call('state', migrate_current_definitions=True, media_paths=paths)
            pinned = c.call('state', input_authority='sealed_media_tool_v1', expected_revision=base['revision'])
            row = c.call('inspect', member_id='main', source_offset=0)
            assert 'second' in row['instructions']['items'][0]['text']
            evidence={'reason':'Explicit component proof scope.', 'evidence_refs':[row['locator']['row_key']]}
            started=time.perf_counter()
            proposed = c.call('interpret_batch', member_id='main', expected_revision=row['revision'], entries=[
                {'command_id':'target.custom_struct_field.remove', 'context':row.get('target_context',{'kind':'target'}),
                    'parameters':{'struct_name':'Pair','offset':2}, 'evidence':evidence},
                {'command_id':'comment.edit', 'context':row['commands']['context'],
                    'parameters':{'text':'Component assembly uses the approved immutable original.'},'evidence':evidence}])
            record_property('semantic_foreground_seconds',time.perf_counter()-started)
            saved=c.complete(proposed,member_id='main')
            action=saved['actions'][0]
            record_property('semantic_durable_seconds',time.perf_counter()-started)
            observed=c.call('inspect',member_id='main',source_offset=0)
            assert 'second' not in observed['instructions']['items'][0]['text']
            assert '2(a0)' in observed['instructions']['items'][0]['text']
            assert observed['comment']=='Component assembly uses the approved immutable original.'
            owners=c.call('state')['owners']
            assert all(owners[k]==v for k,v in base['owners'].items() if k!='main')
            changed = bytearray(original['custom']); changed[-1] ^= 1
            Path(paths['custom']).write_bytes(changed)
            started = time.perf_counter()
            with patch.object(DiskSet, 'build_snapshot', side_effect=AssertionError('component proof rebuilt disk')):
                proof = c.call('verify_member', input_mode='media', member_id='return_view', expected_revision=saved['revision'])
            record_property('component_proof_seconds', time.perf_counter()-started)
            assert proof['canonical_owner'] == 'main'
            assert proof['verification_scope'] == 'member' and proof['media_exact'] is None
            assert proof['members']['main']['native_exact'] and proof['members']['main']['vasm_exact']
            assert proof['members']['return_view']['owner'] == 'main'
            assert proof['assembled_source_bounds'] == [0, 6]
            assert proof['input_authority'] == pinned['input_authority']
            assert proof['tool_authority'] == pinned['tool_authority']
            assert proof['input_mode'] == 'media'
            # This receipt cannot certify unassembled owners or opaque media.
            with pytest.raises(OperationRefusal, match='stale_verification'):
                c.call('review', member_id='main', expected_revision=saved['revision'],
                    action_id=action['action_id'], decision='accept', reason='Not a full disk proof.',
                    verification_id=proof['receipt_id'])
            with fresh_server() as (other, _):
                reopened = Session(other, f)
                with pytest.raises(OperationRefusal):
                    reopened.call('inspect', member_id='main', source_offset=0)
            Path(paths['custom']).write_bytes(original['custom'])
            # One independent whole-media oracle qualifies this component result;
            # it is deliberately outside routine component confirmation.
            started = time.perf_counter()
            full = c.call('verify', expected_revision=saved['revision'])
            record_property('independent_full_oracle_seconds', time.perf_counter()-started)
            assert full['exact'] and full['subject_revision'] == proof['subject_revision']
            assert c.call('rollback', member_id='main', expected_revision=saved['revision'],
                action_id=action['action_id'])['revision'] == pinned['revision']
    finally:
        shutil.rmtree(root, ignore_errors=True)
