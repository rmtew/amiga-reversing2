"""One accepted-root input loan to the existing native allocation planner."""
import contextlib,copy,hashlib,json,tempfile,shutil
from pathlib import Path
import pytest
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server,fresh_server,fixture_backend,accepted_owner
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured,set_phase
from tests.restore_workflow.index_budget import violations
from tests.test_runtime_allocation_plan import definition
from tests.test_bootstrap_layouts import build
from tests.restore_workflow.cases import OperationRefusal,mutate


@contextlib.contextmanager
def fixture(tmp_path,disk,code=0,owners=0,unresolved=False,cpu_reference=False):
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    from amiga_reversing.disasm.binary_source import write_source_descriptor
    data,m=definition(unresolved_value=0x800 if unresolved else None)
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    if cpu_reference:
        source=' move.l #$7f0,d0\n rts\n' if cpu_reference=='numeric' else ' lea.l $4000.l,a0\n rts\n' if cpu_reference=='unrelated' else ' lea.l $7f0.l,a0\n rts\n'
        code_bytes=assemble_platform_source_text_with_c_backend('amiga-raw',' SECTION code,code\n ORG 0\n'+source,project_root=ROOT)[0]
        data=data[:16]+code_bytes+data[16+len(code_bytes):]
        m['manual_representations']=[] if cpu_reference in ('numeric','unrelated') else [dict(hunk=0,addr=16,end=22,element_kind='absolute_address',operand_index=0,style='symbol',symbol='BODY_STORAGE',value=0x7f0,width_bytes=4)]
    extra=''.join(' moveq #0,d2\n rts\n' for _ in range(code))
    if extra:data+=assemble_platform_source_text_with_c_backend('amiga-raw',' SECTION code,code\n ORG 0\n'+extra,project_root=ROOT)[0]
    m['memory_regions'][0]['size']=len(data)
    m['bootstrap_contracts'][0].update(file_size=len(data),copied_source_end=len(data),input_sha256=hashlib.sha256(data).hexdigest())
    m['execution_views'][0]['source_end']=len(data)
    m['memory_layouts'][0].update(placements=[],bootstrap_variant='native');m.pop('selected_memory_layout_id',None)
    provenance=dict(seed_origin='manual_analysis',review_status='seeded',citation='Public allocation-input contract.')
    for family in ('seeded_entities','target_equates','execution_views','manual_representations'):
        for i,row in enumerate(m.get(family,[])):
            row.update(provenance)
            if family=='execution_views':row['name']='allocation_view_'+str(i)
    m['seeded_code_entrypoints']=([dict(hunk=0,addr=16,name='runtime_reference',**provenance)] if cpu_reference else [])+[dict(hunk=0,addr=512+4*i,name='unrelated_'+str(i),**provenance) for i in range(code)]
    m={**target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=())),**m}
    TargetMetadata.from_dict(m)
    text=' SECTION code,code\n ORG 0\n'+''.join(' DC.B '+','.join('$%02X'%b for b in data[i:i+16])+'\n' for i in range(0,len(data),16))
    path=tmp_path/'source.s';path.write_text(text)
    if not disk:
        with project_fixture(source_path=path,metadata_fields=m) as f:
            write_source_descriptor(f['root'],{'kind':'raw_binary','path':str(f['original']),'address_model':'runtime_absolute','load_address':0,'entrypoint':0,'code_start_offset':0})
            yield f,{},m,data
    else:
        from tests.test_disk_set import fixture as make
        root=Path(tempfile.mkdtemp(prefix='allocation_inputs_',dir=ROOT/'targets'));root.rmdir()
        _,root,paths,_=make(tmp_path,project_root=ROOT,target_name=root.name,main_text=text,main_data=data,main_metadata=m,
            return_offset=4,extra_owners=owners,context_overrides={'main':{'load_address':0,'entrypoint':0},'overlay':{'load_address':0,'entrypoint':0},'return_view':{'load_address':4,'entrypoint':4}})
        try:yield {'root':root,'target':root.name,'media_paths':paths,'admission_member_id':'main'},{'member_id':'main'},m,data
        finally:shutil.rmtree(root,ignore_errors=True)


@pytest.mark.parametrize('disk,code,owners',[(False,0,0),(False,64,0),(True,0,0),(True,64,0),(True,0,32)])
def test_normal_plan_uses_only_owned_reference_sites(tmp_path,monkeypatch,record_property,disk,code,owners):
    from amiga_reversing.tools import definition_append_current as primary,source_definition_records as records
    from amiga_reversing.tools.definition_append_store import AppendStore
    with fixture_backend('append-first'),fixture(tmp_path,disk,code,owners) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        # Independent complete native producer is outside the measured request.
        a=build(tmp_path,m,data)
        try:expected=a.runtime_allocation_plan('body','diagnostic')
        finally:a.close()
        value=AppendStore.value;payloads=[]
        def read(store,key,ref,**kw):
            if '\x1fr\x1faccepted_source_program\x1f' in key:
                offset=int(key.rsplit(':',1)[1],16);payloads.append(offset)
                assert offset in (2,4,6,8),'unrelated source payload'
            return value(store,key,ref,**kw)
        def forbidden(*a,**kw):raise AssertionError('planner cannot hydrate/render/reanalyse the owner')
        with monkeypatch.context() as patch,measured(allocation_counts=True,read_sets=True) as work:
            patch.setattr(primary.AppendCurrent,'document',forbidden);patch.setattr(records,'_create_source_artifact',forbidden)
            patch.setattr(AppendStore,'value',read)
            set_phase('normal_allocation_plan')
            result=c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic',**route)
        assert result['plan']==expected and result['definition_root_pin']['revision']==base
        assert c.ready()['revision']==base and payloads
        errors=violations(work,require_writes=False)
        record_property('allocation_plan_work',json.dumps({'disk':disk,'code':code,'owners':owners,'work':work,'source_payload_offsets':payloads,'violations':errors,'planning_work':result['planning_work']}))
        assert result['planning_work']['native_allocator']['enabled'] is True
        assert result['planning_work']['native_allocator']['calls']>0
        assert not errors,errors
        with fresh_server() as (fresh,counts):
            assert Session(fresh,f).call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic',**route)['plan']==expected
        assert not any(counts.values())


def test_held_plan_is_not_presented_as_current_and_stale_coverage_refuses(tmp_path):
    from amiga_reversing.tools.definition_allocation_inputs import plan
    from amiga_reversing.tools import definition_resources as resources,definition_append_current as primary
    with fixture_backend('append-first'),fixture(tmp_path,False) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        before=c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')
        with accepted_owner(f) as current:pin=current.root_binding
        note=mutate(c,'comment.edit',{'text':'Independent annotation.'},offset=0)
        after=c.call('allocation_plan',expected_revision=note['revision'],region_id='body',layout_id='diagnostic')
        assert after['plan']==before['plan']
        with pytest.raises(OperationRefusal,match='stale'):
            c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')
        with accepted_owner(f,revision=pin) as held:
            assert plan(held,'body','diagnostic',None)==before['plan'];resources.before_publish()
        with pytest.raises(OperationRefusal,match='unsupported'):
            c.call('allocation_plan',expected_revision=note['revision'],revision=base,region_id='body',layout_id='diagnostic')
        with accepted_owner(f) as current:
            group='source_dependencies';saved=current.value(group)
            altered={**saved,'allocation_input_binding':None}
            bad=current.store.commit(primary.selected_replacement(current,group,saved,altered),expected=current.root_binding)
        with pytest.raises(OperationRefusal,match='coverage is stale'):
            c.call('allocation_plan',expected_revision=bad.revision,region_id='body',layout_id='diagnostic')
        assert c.ready()['revision']==bad.revision


@pytest.mark.parametrize('damage',['missing_candidates','changed_source'])
def test_unknown_or_changed_accepted_allocation_inputs_are_not_refreshed(tmp_path,damage):
    from amiga_reversing.tools import definition_append_current as primary,definition_checkpoint as dc
    from amiga_reversing.tools.definition_append_store import PrimaryRecord
    with fixture_backend('append-first'),fixture(tmp_path,False) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        with accepted_owner(f) as cur:
            if damage=='missing_candidates':
                path='source_dependencies';before=cur.value(path)
                native={k:v for k,v in before['memory_regions'].items() if k!='allocation_reference_scope'}
                after={**before,'memory_regions':native,'allocation_input_binding':{**before['allocation_input_binding'],'report_sha256':dc.sha(dc.canonical(native))}}
                changes=primary.selected_replacement(cur,path,before,after)
            else:
                key=primary.rk(cur.owner,'accepted_source_program','00000000:00000008')
                record=cur.access.get(cur.tree,key);body=copy.deepcopy(record['body'])
                body[5][0]['logical_address']+=1
                changes={key:PrimaryRecord(record['header'],body)}
            pin=cur.store.commit(changes,expected=cur.root_binding)
        with pytest.raises(OperationRefusal,match='coverage is (unknown|stale)'):
            c.call('allocation_plan',expected_revision=pin.revision,region_id='body',layout_id='diagnostic')
        assert c.ready()['revision']==pin.revision


@pytest.mark.parametrize('fail_after',[1,20])
def test_native_allocation_plan_failure_discards_every_borrowed_input(tmp_path,monkeypatch,fail_after):
    import ctypes as C
    from amiga_reversing.tools import definition_allocation_inputs as inputs,definition_checkpoint as dc
    with fixture_backend('append-first'),fixture(tmp_path,False) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        function=inputs.plan;cuts=[]
        def failed(*a,**kw):
            dll=dc.cb._platform_file_dll(ROOT);dll.m68k_allocation_fail_after.argtypes=[C.c_size_t]
            dll.m68k_allocation_fail_after(fail_after);cuts.append(fail_after)
            try:return function(*a,**kw)
            finally:
                dll.m68k_allocation_fail_after(0);dll.m68k_allocation_clear_failure()
        with monkeypatch.context() as patch:
            patch.setattr(inputs,'plan',failed)
            with pytest.raises(OperationRefusal,match='accepted allocation input refused'):
                c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')
        assert cuts==[fail_after] and c.ready()['revision']==base
        assert c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')['plan']['status']=='bounded_allocation_candidate'


def test_final_original_and_current_root_guards_are_real(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_allocation_inputs as inputs
    with fixture_backend('append-first'),fixture(tmp_path,False) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        with accepted_owner(f) as cur:original=cur.original
        raw=original.read_bytes();function=inputs.plan;cut=[]
        def changed(*a,**kw):
            result=function(*a,**kw);original.write_bytes(bytes([raw[0]^1])+raw[1:]);cut.append(1);return result
        try:
            with monkeypatch.context() as patch:
                patch.setattr(inputs,'plan',changed)
                with pytest.raises(OperationRefusal):c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')
        finally:original.write_bytes(raw)
        assert cut==[1] and c.ready()['revision']==base


def test_readonly_budget_retains_maxima_and_refuses_hidden_writes():
    from tests.restore_workflow.index_budget import BUDGET
    work={'__coverage__':{'bounded_index_budget':True},'read':{'budget_index_hash_bytes':1,
        'budget_index_parse_bytes':1,'budget_point_routes':1,'index_node_lookups':1,'budget_index_written_bytes':0}}
    assert not violations(work,require_writes=False)
    work['read']['budget_index_written_bytes']=1
    assert 'read-only operation wrote primary bytes' in violations(work,require_writes=False)
    work['read']['budget_index_written_bytes']=0;work['read']['budget_index_hash_bytes']=BUDGET.hash_bytes+1
    assert violations(work,require_writes=False)


@pytest.mark.parametrize('disk',[False,True])
def test_normal_instruction_references_use_exact_native_operand_coordinates(tmp_path,disk):
    with fixture_backend('append-first'),fixture(tmp_path,disk,cpu_reference=True) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        artifact=build(tmp_path,m,data)
        try:expected=artifact.runtime_allocation_plan('body','diagnostic')
        finally:artifact.close()
        assert any(row.get('instruction_source_offset')==16 and row['source_offset']==18 for row in expected['fixups'])
        actual=c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic',**route)
        assert actual['plan']==expected


def test_final_head_move_refuses_current_result_while_independent_edit_survives(tmp_path,monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from amiga_reversing.tools import definition_allocation_inputs as inputs
    with fixture_backend('append-first'),fixture(tmp_path,False) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);other=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        entered,release=threading.Event(),threading.Event();function=inputs.plan
        def held(*a,**kw):
            result=function(*a,**kw);entered.set();assert release.wait(30);return result
        with monkeypatch.context() as patch,ThreadPoolExecutor(max_workers=1) as worker:
            patch.setattr(inputs,'plan',held)
            future=worker.submit(c.call,'allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')
            try:
                assert entered.wait(30)
                note=mutate(other,'comment.edit',{'text':'A second client remains useful.'},offset=0)
            finally:release.set()
            with pytest.raises(OperationRefusal,match='stale|changed'):future.result()
        assert c.ready()['revision']==note['revision']
        assert c.call('allocation_plan',expected_revision=note['revision'],region_id='body',layout_id='diagnostic')['plan']['status']=='bounded_allocation_candidate'


def test_projected_context_never_certifies_preprojection_report(tmp_path):
    from amiga_reversing.tools import definition_allocation_inputs as inputs,definition_append_current as primary
    with fixture_backend('append-first'),fixture(tmp_path,False) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        with accepted_owner(f) as cur:
            cur.store.commit(primary.group_values(cur.owner,'source_routine_inputs',{}),expected=cur.root_binding)
        with accepted_owner(f) as cur:
            # A projected context is an independent producer boundary, not an
            # empty set of references. Exercise the admission binder as well.
            assert inputs.bind_report(cur)=={}
            with pytest.raises(ValueError,match='projected-context coverage is unknown'):
                inputs.plan(cur,'body','diagnostic',None)


def test_numeric_immediate_candidate_is_not_lost_or_promoted_to_fixup(tmp_path):
    with fixture_backend('append-first'),fixture(tmp_path,False,cpu_reference='numeric') as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        artifact=build(tmp_path,m,data)
        try:expected=artifact.runtime_allocation_plan('body','diagnostic')
        finally:artifact.close()
        actual=c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')['plan']
        assert actual==expected
        assert actual['numeric_immediate_candidates_not_fixups']==1
        assert len(actual['fixups'])==1


def test_other_runtime_region_reference_does_not_read_its_source_payload(tmp_path,monkeypatch):
    from amiga_reversing.tools.definition_append_store import AppendStore
    with fixture_backend('append-first'),fixture(tmp_path,False,cpu_reference='unrelated') as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        artifact=build(tmp_path,m,data)
        try:expected=artifact.runtime_allocation_plan('body','diagnostic')
        finally:artifact.close()
        value=AppendStore.value
        def read(store,key,ref,**kw):
            if '\x1fr\x1faccepted_source_program\x1f' in key:
                assert int(key.rsplit(':',1)[1],16)!=16,'unrelated runtime region payload'
            return value(store,key,ref,**kw)
        with monkeypatch.context() as patch:
            patch.setattr(AppendStore,'value',read)
            assert c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')['plan']==expected


@pytest.mark.parametrize('disk',[False,True])
def test_planned_root_frozen_native_and_vasm_bytes_are_exact(tmp_path,disk):
    with fixture_backend('append-first'),fixture(tmp_path,disk) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic',**route)
        proof=c.call('verify',expected_revision=base,**({'media_paths':f['media_paths']} if disk else {}))
        assert proof['exact'] is True
        if disk:
            assert proof['coverage']['complete'] is True
            assert {key:row['sha256'] for key,row in proof['media'].items()}=={key:hashlib.sha256(Path(path).read_bytes()).hexdigest() for key,path in f['media_paths'].items()}
            assert all(row['native_exact'] and row['vasm_exact'] for row in proof['members'].values() if row['kind']=='independent_assembly')
        else:
            assert proof['framework_exact'] is True
            assert proof['original_sha256']==proof['output_sha256']==proof['oracle']['output_sha256']==hashlib.sha256(data).hexdigest()
        assert c.ready()['revision']==base


def test_native_policy_loan_is_authenticated_before_its_lifetime_ends(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_checkpoint as dc
    with fixture_backend('append-first'),fixture(tmp_path,False) as (f,route,m,data),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        expected=c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')['plan']
        load=dc.cb._platform_file_dll;dll=load(ROOT);native=dll.platform_file_accepted_runtime_allocation_v1;seen=[]
        class Mutated:
            def __call__(self,*args):
                path=Path(args[5].decode());before=path.read_bytes()
                after=before.replace(b'"region_id":"body"',b'"region_id":"b0dy"')
                assert after!=before and len(after)==len(before)
                path.write_bytes(after);seen.append(True)
                return native(*args)
        changed=Mutated()
        class Library:
            def __getattr__(self,name):
                return changed if name=='platform_file_accepted_runtime_allocation_v1' else getattr(dll,name)
        with monkeypatch.context() as patch:
            patch.setattr(dc.cb,'_platform_file_dll',lambda *a,**kw:Library())
            with pytest.raises(OperationRefusal,match='policy input changed during native planning'):
                c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')
        assert seen==[True] and c.ready()['revision']==base
        assert c.call('allocation_plan',expected_revision=base,region_id='body',layout_id='diagnostic')['plan']==expected
