"""A data owner replaces real native contributions without acquiring code roots."""
import contextlib
import json
import shutil
import tempfile
import threading
from collections import Counter
from pathlib import Path

import pytest

from amiga_reversing.disasm.binary_source import write_source_descriptor
from amiga_reversing.disasm.source_package import validate_source_package
from amiga_reversing.tools import definition_checkpoint as dc
from tests.restore_workflow.fixture import ROOT, project_fixture, real_server, fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal


@contextlib.contextmanager
def data_owner(tmp_path,disk):
    with contextlib.ExitStack() as stack:
        if disk:
            from tests.test_disk_set import fixture
            root=Path(tempfile.mkdtemp(prefix='restore_data_contribution_',dir=ROOT/'targets'));root.rmdir()
            _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name)
            stack.callback(shutil.rmtree,root,ignore_errors=True)
            f={'root':root,'target':root.name};route={'member_id':'palette'};admit={'media_paths':paths}
        else:
            path=tmp_path/'data.s';path.write_text(' SECTION code,code\n ORG $1000\n dc.b 1,2,3,4\n')
            f=stack.enter_context(project_fixture(source_path=path,metadata_fields={'seeded_code_labels':[]}))
            write_source_descriptor(f['root'],{'kind':'raw_binary','path':str(f['original']),
                'address_model':'runtime_absolute','load_address':0x1000,'entrypoint':None,'code_start_offset':0})
            route={};admit={}
        yield f,route,admit


def owner(f,disk):
    if not disk:
        from amiga_reversing.disasm.restoration_current import open_current
        return open_current(f['root'],project_root=ROOT)
    from amiga_reversing.disasm import restoration_current_disk as current
    project,values,_=current._open(f['root'],{},ROOT)
    source=project.plan._member_source('palette',values)
    return project.open_owner('palette',source.path)


def clean_agreement(f,disk):
    current=owner(f,disk);document=current.document()
    assert document['context']['entry_address'] is None
    assert document['definitions']['spans']==[]
    assert not any(r['kind'] in (1,2) for r in document['definitions']['facts'])
    clean,artifact,_=dc.migrate(current.original,document['policy'],member=document['member'],
        source_revision='independent-data-owner',load_address=document['context']['load_address'],
        entry_address=None,capture_source_definitions=True)
    with contextlib.closing(artifact):
        assert clean['source_selections']==document['source_selections']
        for family in ('facts','spans','labels','label_requests','relative_dispatches'):
            assert Counter(json.dumps(x,sort_keys=True) for x in clean['definitions'][family])==Counter(
                json.dumps(x,sort_keys=True) for x in document['definitions'][family]),family


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
def test_data_only_owned_replacement_propagates_and_preserves_foreground(tmp_path,monkeypatch,disk,record_property):
    with data_owner(tmp_path,disk) as (f,route,admit),real_server() as origin:
        c=Session(origin,f);other=Session(origin,f)
        def call(op,**kw):return c.call(op,**({'binary_assets':True} if op=='export' else route),**kw)
        base=call('state',migrate_current_definitions=True,**admit)['revision'];original=call('export')['package']
        assert call('query',kind='instructions')['items']==[]
        row=call('inspect',source_offset=0,row_kind='data')
        target=row.get('target_context',{'kind':'target'})
        evidence={'reason':'Public four-byte data owner, no executable entry.','evidence_refs':[row['locator']['row_key']]}
        with pytest.raises(OperationRefusal,match='data|owner|conflict'):
            c.complete(call('interpret',expected_revision=base,command_id='target.code.seed',context=target,
                parameters={'hunk':0,'addr':0,'name':'MustNotExecute'},evidence=evidence),**route)
        assert call('state')['revision']==base and call('export')['package']==original
        definitions=[('target.custom_struct.add',{'name':'DataPair','size':4,'fields':[
            {'name':'first','type':'WORD','offset':0,'size':2},{'name':'second','type':'WORD','offset':2,'size':2}]}),
            ('target.data_block.layout.create',{'layout_id':'cells','hunk':0,'source_start':0,'source_end':4,'name':'cells','default_unit':'word'}),
            ('target.data_block.element.set',{'layout_id':'cells','offset':0,'width':4,'kind':'array','array_count':1,
                'array_stride':4,'binding_kind':'custom_struct','type_id':'DataPair'})]
        created=c.complete(call('interpret_batch',expected_revision=base,entries=[
            {'command_id':command,'parameters':parameters,'context':target,'evidence':evidence} for command,parameters in definitions]),**route)
        clean_agreement(f,disk)
        accepted=call('export')['package'];text='\n'.join(v.decode() for p,v in validate_source_package(accepted).items() if p.endswith('.s'))
        assert 'DataPair_second' in text and 'cells:' in text
        target=call('inspect',source_offset=0,row_kind='data').get('target_context',{'kind':'target'})
        producer=dc.reconcile_artifact
        for damage in ('missing','wrong_owner'):
            def incompatible(*a,**kw):
                result=producer(*a,**kw);captured=result[1]
                if damage=='missing':captured.pop('owned_control_output')
                else:
                    contribution=captured['owned_control_output']
                    captured['owned_control_output']={**contribution,'binding':{**contribution['binding'],'member':'foreign-owner'}}
                return result
            with monkeypatch.context() as scope:
                scope.setattr(dc,'reconcile_artifact',incompatible)
                with pytest.raises(OperationRefusal,match='capture.*ownership|contribution'):
                    c.complete(call('interpret',expected_revision=created['revision'],command_id='target.data_block.layout.rename',
                        context=target,parameters={'layout_id':'cells','name':'must_not_publish'},evidence=evidence),**route)
            assert call('state')['revision']==created['revision'] and call('export')['package']==accepted
        # Materialized physical type reinterpretation remains a distinct wider
        # boundary; this repair must not bypass its ownership guard.
        with pytest.raises(OperationRefusal,match='materialized physical|materialized record'):
            c.complete(call('interpret',expected_revision=created['revision'],command_id='target.custom_struct_field.rename',
                context=target,parameters={'struct_name':'DataPair','offset':2,'name':'unsupported'},evidence=evidence),**route)
        assert call('state')['revision']==created['revision'] and call('export')['package']==accepted
        entered,release=threading.Event(),threading.Event();native=dc.reconcile_artifact;captures=[]
        def gated(document,*args,**kwargs):
            assert document['context']['entry_address'] is None
            result=native(document,*args,**kwargs);captures.append(result[1]['output_ownership'])
            assert result[1]['spans']==[] and result[1]['output_ownership']['complete']
            entered.set();assert release.wait(20)
            return result
        monkeypatch.setattr(dc,'reconcile_artifact',gated)
        target=call('inspect',source_offset=0,row_kind='data').get('target_context',{'kind':'target'})
        pending=call('interpret',expected_revision=created['revision'],command_id='target.data_block.layout.rename',
            context=target,parameters={'layout_id':'cells','name':'renamed_cells'},evidence=evidence)
        try:
            assert entered.wait(15),call('state',state_scope='job',job_id=pending['job']['job_id'])['job'].get('error')
            old=other.call('inspect',source_offset=0,row_kind='data',**route)
            note=other.call('interpret',expected_revision=old['revision'],command_id='comment.edit',
                context=old['commands']['context'],parameters={'text':'Independent data note.'},
                evidence={'reason':'Exact current data row during pending replacement.','evidence_refs':[old['locator']['row_key']]},**route)
            note=other.complete(note,**route)
            assert call('state')['revision']==note['revision']!=created['revision'] and not release.is_set()
            assert b'Independent data note.' in b'\n'.join(validate_source_package(other.call('export',binary_assets=True)['package']).values())
        finally:release.set()
        changed=c.complete(pending,**route)
        assert changed['job']['discarded_work']==changed['job']['retried_work']==0 and len(captures)==1
        monkeypatch.setattr(dc,'reconcile_artifact',native)
        clean_agreement(f,disk)
        saved=call('export')['package'];text='\n'.join(v.decode() for p,v in validate_source_package(saved).items() if p.endswith('.s'))
        assert 'renamed_cells:' in text and '\ncells:' not in text and 'DataPair_second' in text and 'Independent data note.' in text
        with fresh_server() as (fresh_origin,work):
            fresh=Session(fresh_origin,f)
            assert fresh.call('export',binary_assets=True)['package']==saved
            fresh.call('rollback',expected_revision=changed['revision'],action_id=changed['action']['action_id'],**route)
            still=fresh.call('export',binary_assets=True)['package'];assert b'Independent data note.' in b'\n'.join(validate_source_package(still).values())
            current=fresh.call('state',**route)['revision']
            fresh.call('rollback',expected_revision=current,action_id=note['action']['action_id'],**route)
            assert fresh.call('export',binary_assets=True)['package']==accepted
            fresh.call('rollback',expected_revision=fresh.call('state',**route)['revision'],action_id=created['actions'][0]['action_id'],**route)
            assert fresh.call('state',**route)['revision']==base and fresh.call('export',binary_assets=True)['package']==original
        assert not any(work.values())
        record_property('data_only_owned',{'disk':disk,'real_native_captures':len(captures),'owned':captures,
            'foreground_saved_before_release':True,'clean_fact_request_multiset':True,'fresh_inverse_exact':True,
            'data_to_code_refused':True,'corrupt_native_contribution_refused':True,'physical_type_reinterpretation_refused':True,'native_engine':dc.cb.native_backend_identity(ROOT)['sha256']})


def test_explicit_no_entry_roundtrips_without_weakening_entry_bounds(tmp_path):
    from amiga_reversing.disasm.binary_source import _load_raw_binary_source
    raw=tmp_path/'source.bin';raw.write_bytes(b'\x4e\x75\x4e\x75')
    descriptor={'path':str(raw),'address_model':'runtime_absolute','load_address':0x1000,
        'entrypoint':None,'code_start_offset':0}
    data=_load_raw_binary_source(descriptor,tmp_path,ROOT)
    assert data.entrypoint is data.local_entrypoint is data.analysis_entrypoint is None
    assert _load_raw_binary_source({**descriptor,'entrypoint':0x1000},tmp_path,ROOT).local_entrypoint==0
    for entry in (0xfff,0x1004):
        with pytest.raises(ValueError,match='entrypoint'):
            _load_raw_binary_source({**descriptor,'entrypoint':entry},tmp_path,ROOT)
    with pytest.raises(KeyError):
        _load_raw_binary_source({k:v for k,v in descriptor.items() if k!='entrypoint'},tmp_path,ROOT)


@pytest.mark.parametrize('unsafe',[
    {'seeded_code_entrypoints':[{'addr':0}]},
    {'seeded_code_labels':[{'addr':0,'name':'NotADataLabel'}]},
    {'seeded_entities':[{'type':'code','addr':0}]},
    {'seeded_entities':[{'addr':0}]},
],ids=['entry-zero','code-label','code-entity','unclassified-entity'])
def test_data_only_policy_is_known_data_not_an_empty_unknown(unsafe):
    dc.require_data_only_policy({'seeded_entities':[{'type':'data','addr':0}]})
    with pytest.raises(ValueError,match='data-only.*data-to-code'):
        dc.require_data_only_policy(unsafe)
