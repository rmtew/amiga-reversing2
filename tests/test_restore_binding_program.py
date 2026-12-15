"""One normalized accepted program through real mutation and cold consumers."""
import json,time
import pytest
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured,set_phase
from tests.restore_workflow.index_budget import violations
from tests.test_restore_append_semantic_generation import edit
from amiga_reversing.tools import definition_resources as resources,definition_checkpoint as dc
from amiga_reversing.disasm import restoration_append as append


def full_oracle(fixture,route,*,compare_effect_sites=None):
    with resources.operation():
        current=append.open_current(fixture['root'],route,ROOT);actual=current.document()
        clean,artifact,_=dc.migrate(current.original,actual['policy'],member=actual['member'],
            load_address=actual['context']['load_address'],entry_address=actual['context']['entry_address'],
            source_revision='independent-binding-lifecycle',capture_source_definitions=True,
            **({'disk_owner_binding':actual['disk_owner_binding']} if 'disk_owner_binding' in actual else {}))
        try:
            for name in ('source_globals','source_selections','source_presentation'):
                assert actual[name]==clean[name],name
            for name in ('facts','label_requests'):
                assert sorted(map(dc.canonical,actual['definitions'][name]))==sorted(map(dc.canonical,clean['definitions'][name])),name
            if compare_effect_sites is not None:
                # Real readonly/affine, array, storage and call-effect output,
                # not only its rendered spelling or final array dimensions.
                for kind in (9,10,11,12,13):
                    selected=lambda d:[r for r in d['source_dependencies']['rows'] if r['consumer'] in compare_effect_sites and r['kind']==kind]
                    assert sorted(map(dc.canonical,selected(actual)))==sorted(map(dc.canonical,selected(clean))),('native effects',kind)
        finally:artifact.close()
        return actual,current.root_binding


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('count',[0,64])
def test_normal_retarget_cold_rename_preserves_binding_consumers(tmp_path,disk,count,monkeypatch,record_property):
    from amiga_reversing.tools import definition_append_current as primary
    seeds=({'entry_offset':12,'register':'A1','struct_name':'Pair'},)
    with fixture_case(tmp_path,disk,extra_code=count,additional_entry_register_seeds=seeds) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);start=time.perf_counter()
        base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        admission=time.perf_counter()-start
        before,pin=full_oracle(fixture,route)
        assert all('Pair_second' in str(c.call('inspect',source_offset=offset,expected_revision=base,**route)) for offset in (6,12))
        def forbidden(*a,**kw):raise AssertionError('BINDING LIFECYCLE: normal selected edit hydrated the owner')
        results=[]
        with monkeypatch.context() as local,measured(read_sets=True,allocation_counts=True) as retarget_work:
            local.setattr(primary.AppendCurrent,'document',forbidden)
            set_phase('retarget_save');start=time.perf_counter()
            changed=edit(c,route,'target.code.register_seed.add',{'hunk':0,'addr':12,'register':'A1','struct_name':'Other'})
            set_phase('retarget_current')
            retarget=c.call('inspect',source_offset=12,expected_revision=changed['revision'],include_outgoing_references=True,**route)
            results.append(time.perf_counter()-start)
        assert 'Other_extra' in str(retarget) and 'Pair_second' not in str(retarget)
        full_oracle(fixture,route)
        from amiga_reversing.tools import definition_owned_program as owned,definition_binding_program as bindings
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            normalized=[current.logical_claim(owned.GROUP,owned.key(0,o))['body'] for o in (6,12)]
            left=current.logical_namespace('Pair_second')['binding_subject']
            right=current.logical_namespace('Other_extra')['binding_subject']
            assert left!=right
            assert 'Pair_second' not in json.dumps(normalized[0]) and 'Other_extra' not in json.dumps(normalized[1])
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture);start=time.perf_counter()
            cold.call('inspect',source_offset=12,expected_revision=changed['revision'],include_outgoing_references=True,**route)
            reopen=time.perf_counter()-start
        cold=Session(origin,fixture)  # Actual normal route, observable in this process.
        with monkeypatch.context() as local,measured(read_sets=True,allocation_counts=True) as rename_work:
            local.setattr(primary.AppendCurrent,'document',forbidden)
            set_phase('rename_save');start=time.perf_counter()
            renamed=edit(cold,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
            set_phase('rename_current')
            live=[cold.call('inspect',source_offset=offset,expected_revision=renamed['revision'],include_outgoing_references=True,**route) for offset in (6,12)]
            results.append(time.perf_counter()-start)
        assert 'RenamedPair_second' in str(live[0]) and 'Other_extra' in str(live[1])
        assert 'RenamedPair_second' not in str(live[1])
        full_oracle(fixture,route)
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            assert [current.logical_claim(owned.GROUP,owned.key(0,o))['body'] for o in (6,12)]==normalized
            assert current.logical_namespace('Pair_second') is None
            assert current.logical_namespace('RenamedPair_second')['binding_subject']==left
            assert current.logical_namespace('Other_extra')['binding_subject']==right
            for ident,offset in ((left,6),(right,12)):
                prefix=bindings.rprefix(current.owner,ident)
                assert list(current.store.keys(current.tree,prefix))==[prefix+owned.key(0,offset)]
            held=current.store.open_current(revision=pin).document()
            for name in ('policy','source_globals','source_selections'):assert held[name]==before[name]
        assert cold.call('rollback',expected_revision=renamed['revision'],action_id=renamed['action']['action_id'],**route)['revision']==changed['revision']
        assert cold.call('rollback',expected_revision=changed['revision'],action_id=changed['action']['action_id'],**route)['revision']==base
        full_oracle(fixture,route)
        record_property('binding_lifecycle',json.dumps({'disk':disk,'count':count,'admission_seconds':admission,'cold_read_seconds':reopen,
            'save_to_current_seconds':results,'retarget_work':retarget_work,'rename_work':rename_work,
            'retarget_violations':violations(retarget_work),'rename_violations':violations(rename_work)}))
        assert not violations(retarget_work),violations(retarget_work)
        assert not violations(rename_work),violations(rename_work)


@pytest.mark.parametrize('damage',['native_use','native_before_use','reverse_route'])
def test_normal_retarget_refuses_incomplete_owned_contribution(tmp_path,damage,monkeypatch):
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import source_definition_records as sr,definition_append_current as primary
    seeds=({'entry_offset':12,'register':'A1','struct_name':'Pair'},)
    with fixture_case(tmp_path,False,additional_entry_register_seeds=seeds) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        if damage in ('native_use','native_before_use'):
            from amiga_reversing.tools import definition_type_scopes as scopes
            capture=scopes.region_bundle;removed=[]
            def omitted(*a,**kw):
                result=capture(*a,**kw)
                for program in (result['canonical_programs'][:1] if damage=='native_before_use' else result['canonical_programs']):
                    removed.extend(u for u in program['uses'] if u['kind']==4)
                    program['uses']=[u for u in program['uses'] if u['kind']!=4]
                assert removed,'negative must damage actual native output'
                return result
            monkeypatch.setattr(scopes,'region_bundle',omitted)
        else:
            replace=primary.selected_replacement
            def omitted(current,name,*a,**kw):
                result=replace(current,name,*a,**kw)
                return {k:v for k,v in result.items() if not ('\x1fconsumers\x1f' in k and v is not None)}
            monkeypatch.setattr(primary,'selected_replacement',omitted)
        def forbidden(*a,**kw):raise AssertionError('incomplete producer must refuse; cannot reconstruct owner')
        monkeypatch.setattr(primary.AppendCurrent,'document',forbidden)
        with pytest.raises(OperationRefusal,match='native|owned|binding|incomplete|reconstruct'):
            edit(c,route,'target.code.register_seed.add',{'hunk':0,'addr':12,'register':'A1','struct_name':'Other'})
        assert c.call('state')['revision']==base
        assert 'Pair_second' in str(c.call('inspect',expected_revision=base,source_offset=12))


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('interference',['destination','consumer'])
def test_normal_name_frontier_revalidates_concurrent_writer(tmp_path,disk,interference,monkeypatch):
    from threading import Event
    from tests.test_restore_authored_mutation_contract import scene
    from tests.test_restore_caller_session import MemberSession
    from tests.restore_workflow.cases import mutate,OperationRefusal
    from tests.restore_workflow.families import act
    from amiga_reversing.tools import definition_binding_program as bindings
    with scene(tmp_path,disk,0,monkeypatch) as (first,route,base):
        second=MemberSession(first.origin,first.fixture)
        entered,released=Event(),Event();seen=[];require=bindings.AcceptedBindingReplacement.require
        def gate(result,*a,**kw):
            if not seen:
                seen.append(True);entered.set();assert released.wait(30)
            return require(result,*a,**kw)
        with monkeypatch.context() as local:
            local.setattr(bindings.AcceptedBindingReplacement,'require',gate)
            pending=mutate(first,'label.rename',{'name':'reserved_binding'},offset=28,row_kind='label',wait_ready=False)
            assert pending.get('pending') and entered.wait(15)
            try:
                if interference=='destination':
                    other=mutate(second,'label.rename',{'name':'reserved_binding'},offset=36,row_kind='label')
                else:
                    act(second,'target.data_block.layout.create',{'layout_id':'new_reader','hunk':0,'source_start':40,'source_end':44,'name':'new_reader','default_unit':'long'})
                    act(second,'target.data_block.element.set',{'layout_id':'new_reader','offset':0,'width':4,'kind':'scalar'})
                    other=act(second,'target.data_block.element.interpret_ref',{'layout_id':'new_reader','offset':0,'width':4,'reference_kind':'absolute',
                        'target_hunk':0,'target_offset':28,'source_value':0x101c,'runtime_address':0x101c})
                head=second.ready()['revision']
                assert not released.is_set()
            finally:released.set()
            with pytest.raises(OperationRefusal,match='conflict|changed|membership|destination'):
                first.complete(pending)
        assert first.ready()['revision']==head
        if interference=='destination':assert 'reserved_binding' in str(first.call('inspect',source_offset=4))
        else:
            incoming=first.call('query',kind='references',source_offset=40,direction='outgoing')['items']
            assert any(r['target_offset']==28 for r in incoming)
            selected=first.call('query',kind='references',source_offset=28,direction='incoming')
            assert selected['reference_scope']=='complete_owner_for_unclassified_reverse_domain'
            assert any(r['source_offset']==40 for r in selected['items'])


def _fanout_source(users):
    from tests.restore_workflow.fixture import nominal_pair_metadata
    def program(code=0,types=0):
        text=' SECTION code,code\n ORG $1000\n'
        metadata=nominal_pair_metadata(entry=0)
        base=dict(metadata['entry_register_seeds'][0])
        metadata['entry_register_seeds']=[{**base,'entry_offset':6*n} for n in range(users)]
        metadata['seeded_code_entrypoints']=[{'hunk':0,'addr':6*n,'name':'user_'+str(n),'seed_origin':'manual_analysis','review_status':'seeded','citation':'Actual independent reader.'} for n in range(1,users)]
        for n in range(users):text+=' move.w 2(a0),d0\n rts\n'
        for n in range(code):
            offset=6*users+4*n
            metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':offset,'name':'unrelated_'+str(n),
                'seed_origin':'manual_analysis','review_status':'seeded','citation':'Unrelated code growth control.'})
            text+=' moveq #0,d2\n rts\n'
        return text+' dc.w 0\n',metadata
    return program


@pytest.mark.parametrize('users',[1,2,4])
def test_normal_rename_charges_real_consumer_fanout(tmp_path,users,monkeypatch,record_property):
    from tests.restore_workflow import persistent_session as fixtures
    program=_fanout_source(users)
    monkeypatch.setattr(fixtures,'_fixture_source',program)
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        with measured(read_sets=True,allocation_counts=True) as work:
            row=c.call('inspect',source_offset=0,expected_revision=base)
            saved=c.complete(c.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Actual independently admitted consumers.','evidence_refs':[row['locator']['row_key']]}))
            for n in range(users):assert 'RenamedPair_second' in str(c.call('inspect',source_offset=6*n,include_outgoing_references=True,expected_revision=saved['revision']))
        full_oracle(fixture,route)
        record_property('actual_binding_fanout',json.dumps({'users':users,'work':work,'violations':violations(work),'profile':saved['job']['reconciliation']}))
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base
        assert saved['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
        assert not violations(work),violations(work)


@pytest.mark.parametrize('disk,code,owners,history',[
    (False,64,0,0),(False,0,0,32),(True,0,0,0),(True,64,0,0),(True,0,64,0),(True,0,0,32)],
    ids=['raw-code64','raw-history32','disk-base','disk-code64','disk-owners64','disk-history32'])
def test_shared_rename_separates_unrelated_growth(tmp_path,disk,code,owners,history,monkeypatch,record_property):
    from tests.restore_workflow import persistent_session as fixtures
    from amiga_reversing.tools import definition_append_current as primary,definition_owned_program as owned
    from amiga_reversing.tools.definition_append_store import AppendStore
    monkeypatch.setattr(fixtures,'_fixture_source',_fanout_source(4))
    with fixture_case(tmp_path,disk,extra_code=code,extra_owners=owners) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        for n in range(history):
            row=c.call('inspect',source_offset=22,expected_revision=base,**route)
            base=c.complete(c.call('interpret',expected_revision=base,command_id='comment.edit',
                context=row['commands']['context'],parameters={'text':'Unrelated retained history '+str(n)},
                evidence={'reason':'Independent committed-history scale.','evidence_refs':[row['locator']['row_key']]},**route))['revision']
        seen=set();value=AppendStore.value
        def selected(store,key,*a,**kw):
            if '\x1fr\x1f'+owned.GROUP+'\x1f' in key:
                assert key.split('\x1f',1)[0]==('main' if disk else fixture['target']),'unrelated canonical owner payload'
                offset=int(key.rsplit('\x1f',1)[1][9:],16)
                assert offset<24,'unrelated source payload read by shared rename'
                seen.add(offset)
            return value(store,key,*a,**kw)
        def forbidden(*a,**kw):raise AssertionError('shared rename hydrated a whole owner')
        with monkeypatch.context() as local,measured(read_sets=True,allocation_counts=True) as work:
            local.setattr(primary.AppendCurrent,'document',forbidden);local.setattr(AppendStore,'value',selected)
            set_phase('shared_authoring');row=c.call('inspect',source_offset=0,expected_revision=base,**route)
            set_phase('shared_save')
            saved=c.complete(c.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},
                parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Actual four-reader contribution.','evidence_refs':[row['locator']['row_key']]},**route))
            for offset in range(0,24,6):
                set_phase('shared_current_'+str(offset))
                assert 'RenamedPair_second' in str(c.call('inspect',source_offset=offset,include_outgoing_references=True,expected_revision=saved['revision'],**route))
        full_oracle(fixture,route)
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture)
            assert 'RenamedPair_second' in str(cold.call('inspect',source_offset=18,expected_revision=saved['revision'],include_outgoing_references=True,**route))
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)['revision']==base
        record_property('shared_generation_growth',json.dumps({'disk':disk,'code':code,'owners':owners,'history':history,
            'source_offsets':sorted(seen),'work':work,'violations':violations(work),'profile':saved['job']['reconciliation']}))
        assert saved['job']['reconciliation']['generation_handoff']['pipeline_input_builds']==1
        assert saved['job']['reconciliation']['generation_handoff']['policy_parse_passes']==2
        assert not violations(work),violations(work)


def test_shared_input_claims_do_not_hide_an_omitted_participant(tmp_path,monkeypatch):
    import copy
    from tests.restore_workflow import persistent_session as fixtures
    from amiga_reversing.tools import definition_type_scopes as scopes,definition_owned_program as owned
    monkeypatch.setattr(fixtures,'_fixture_source',_fanout_source(2))
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,storage_backend='append-first')
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            records=[current.value(scopes.PREFIX+'Pair'),current.value(scopes.ROUTINES+'00000000'),current.value(scopes.ROUTINES+'00000006')]
            scopes._check_input_generation(current,records)
            for damage in ('label','policy','binding','dependency'):
                changed=copy.deepcopy(records)
                if damage=='label':changed[1]['label_reads']['routes'].clear()
                elif damage=='policy':changed[1]['policy_reads']['families']['entry_register_seeds']['prefixes'].clear()
                elif damage=='binding':changed[1]['binding']['input']['sha256']='f'*64
                else:changed[1]['dependencies']['source_presentation']='f'*64
                with pytest.raises(ValueError):scopes._check_input_generation(current,changed)
            inputs=owned.AcceptedGenerationInputs.selected(current,[(0,6),(6,12)])
            assert inputs.units(current,0,6)[0]['source_offset']==0
            from amiga_reversing.tools.definition_binding_program import operation_inputs
            definitions=operation_inputs(current);assert definitions.definitions
            with pytest.raises(ValueError,match='unowned'):
                inputs.at(current,12)
            with pytest.raises(ValueError,match='owner/root/lifetime'):
                inputs.require(copy.copy(current))
        with resources.operation(),pytest.raises(ValueError,match='owner/root/lifetime'):
            inputs.require(current)
        assert definitions.closed and not definitions.definitions and not definitions.locations


@pytest.mark.parametrize('disk',[False,True])
def test_shared_four_reader_frozen_bytes(tmp_path,disk,monkeypatch,record_property):
    from tests.restore_workflow import persistent_session as fixtures
    monkeypatch.setattr(fixtures,'_fixture_source',_fanout_source(4))
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        saved=edit(c,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        assert saved['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
        proof=c.call('verify',expected_revision=saved['revision'],**({} if disk else {'binary_assets':True}),**route)
        assert proof['exact'] and proof['definition_root_pin']['revision']==saved['revision']
        record_property('shared_frozen_bytes',json.dumps(proof))
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_shared_outputs_do_not_reenter_native_capture(tmp_path,disk,monkeypatch):
    from tests.restore_workflow import persistent_session as fixtures
    from amiga_reversing.tools import source_definition_records as source
    monkeypatch.setattr(fixtures,'_fixture_source',_fanout_source(4))
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)
        def forbidden(*a,**kw):raise AssertionError('selected output re-entered native capture through named interchange')
        with monkeypatch.context() as local:
            local.setattr(source.AcceptedProgramInput,'capture',forbidden)
            saved=edit(c,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        assert saved['job']['reconciliation']['generation_handoff']['named_recapture_pairs']==0
        for offset in range(0,24,6):
            assert 'RenamedPair_second' in str(c.call('inspect',source_offset=offset,include_outgoing_references=True,expected_revision=saved['revision'],**route))
        full_oracle(fixture,route)


def test_operation_capture_arena_matches_owned_kernel_and_discards_failed_loans(tmp_path):
    import ctypes as C
    from amiga_reversing.tools import source_definition_records as source
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,storage_backend='append-first')
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT);document=current.document()
            dll=dc.cb._platform_file_dll(ROOT);program,keep=source.prepare_program(dll,document)
            heap=source.ProgramGeneration()
            create=dll.m68k_render_source_generation_create_v2
            create.argtypes=[C.POINTER(source.Globals),C.POINTER(source.Instruction),C.c_size_t,C.c_uint32,C.POINTER(source.ProgramGeneration)]
            create.restype=C.c_int
            assert create(C.byref(program.globals),program.instructions,program.instruction_count,31,C.byref(heap))==0
            with heap.owned(dll):expected=heap.encoded(dll)
            dll.arena_create.argtypes=[C.c_size_t];dll.arena_create.restype=C.c_void_p
            dll.arena_destroy.argtypes=[C.c_void_p];dll.arena_reset_reuse.argtypes=[C.c_void_p]
            loan=dll.m68k_render_source_generation_create_arena
            loan.argtypes=create.argtypes[:-1]+[C.c_void_p,C.POINTER(source.ProgramGeneration)];loan.restype=C.c_int
            failures=successes=0
            for threshold in range(1,13):
                arena=dll.arena_create(4096);assert arena
                value=source.ProgramGeneration()
                try:
                    dll.m68k_allocation_fail_after(C.c_size_t(threshold))
                    rc=loan(C.byref(program.globals),program.instructions,program.instruction_count,31,arena,C.byref(value))
                    dll.m68k_allocation_fail_after(C.c_size_t(0));dll.m68k_allocation_clear_failure()
                    if rc:
                        failures+=1;assert not value.state and not value.instructions and not value.storage_arena
                    else:
                        successes+=1;assert value.storage_arena==arena
                        assert value.encoded(dll)==expected
                    with value.owned(dll):pass
                    dll.arena_reset_reuse(arena)
                    assert expected==heap_bytes(program,dll)
                finally:
                    dll.m68k_allocation_fail_after(C.c_size_t(0));dll.m68k_allocation_clear_failure();dll.arena_destroy(arena)
            assert failures and successes


def heap_bytes(program,dll):
    """Independent owning capture of the original borrowed input after failure."""
    import ctypes as C
    from amiga_reversing.tools import source_definition_records as source
    value=source.ProgramGeneration()
    assert dll.m68k_render_source_generation_create_v2(C.byref(program.globals),program.instructions,program.instruction_count,31,C.byref(value))==0
    with value.owned(dll):return value.encoded(dll)


def test_selected_mutable_media_keeps_final_full_original_check(tmp_path,monkeypatch):
    from pathlib import Path
    from tests.restore_workflow import persistent_session as fixtures
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import definition_region_storage as regions
    monkeypatch.setattr(fixtures,'_fixture_source',_fanout_source(4))
    with fixture_case(tmp_path,True,extra_owners=2) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        path=Path(next(iter(route['media_paths'].values())));original=path.read_bytes()
        evaluate=regions.evaluate;changed=[]
        def late(*a,**kw):
            result=evaluate(*a,**kw)
            if not changed:
                path.write_bytes(original[:-1]+bytes([original[-1]^1]));changed.append(True)
            return result
        try:
            with monkeypatch.context() as local:
                local.setattr(regions,'evaluate',late)
                with pytest.raises(OperationRefusal,match='original|media|identity|bytes|sha'):
                    edit(c,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
            assert changed
            with fresh_server() as (fresh,_),pytest.raises(OperationRefusal,match='media|identity|bytes|sha'):
                Session(fresh,fixture).call('inspect',expected_revision=base,source_offset=0,**route)
        finally:path.write_bytes(original)
        assert c.call('state',**route)['revision']==base


def test_selected_input_root_cannot_rebind_unrelated_member_metadata(tmp_path):
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,True,extra_owners=1) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            key='@plan/member/extra_0';before=current.store.get(current.tree,key);assert before is not None
            bad=current.store.commit({key:{**before,'sha256':'f'*64}},expected=current.root_binding)
        # Fault injection publishes a syntactically valid tree, not an admitted
        # input root. Neither a warm nor a cold normal consumer may bless it.
        with pytest.raises(OperationRefusal,match='input root'):
            c.call('inspect',expected_revision=bad.revision,source_offset=6,**route)
        with fresh_server() as (fresh,_),pytest.raises(OperationRefusal,match='input root'):
            Session(fresh,fixture).call('inspect',expected_revision=bad.revision,source_offset=6,**route)


@pytest.mark.parametrize('disk',[False,True])
def test_normal_binding_final_frozen_bytes(tmp_path,disk,record_property):
    seeds=({'entry_offset':12,'register':'A1','struct_name':'Pair'},)
    with fixture_case(tmp_path,disk,additional_entry_register_seeds=seeds) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)
        edit(c,route,'target.code.register_seed.add',{'hunk':0,'addr':12,'register':'A1','struct_name':'Other'})
        saved=edit(c,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        proof=c.call('verify',expected_revision=saved['revision'],**({} if disk else {'binary_assets':True}),**route)
        assert proof['exact'] and proof['revision']==saved['revision']
        assert proof['definition_root_pin']['revision']==saved['revision']
        record_property('binding_frozen_bytes',json.dumps(proof))


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('interference',['consumer','destination'])
def test_normal_typed_name_rechecks_new_consumer_or_destination(tmp_path,disk,interference,monkeypatch):
    from threading import Event
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import definition_region_storage as regions
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        first=Session(origin,fixture);second=Session(origin,fixture)
        base=first.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        entered,released=Event(),Event();once=[];evaluate=regions.evaluate
        def gate(*a,**kw):
            result=evaluate(*a,**kw)
            if not once:
                once.append(True);entered.set();assert released.wait(30)
            return result
        row=first.call('inspect',expected_revision=base,source_offset=6,**route)
        with monkeypatch.context() as local:
            local.setattr(regions,'evaluate',gate)
            pending=first.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},
                parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Prepared exact typed consumer cone.','evidence_refs':[row['locator']['row_key']]},**route)
            assert entered.wait(15)
            try:
                if interference=='consumer':
                    other=edit(second,route,'target.code.register_seed.add',{'hunk':0,'addr':12,'register':'A1','struct_name':'Pair'})
                else:
                    other=edit(second,route,'target.custom_struct.add',{'name':'RenamedPair','size':4,'fields':[{'name':'second','type':'WORD','size':2,'offset':2}]})
                head=other['revision'];assert not released.is_set()
            finally:released.set()
            with pytest.raises(OperationRefusal,match='conflict|changed|namespace|membership'):
                first.complete(pending,**({'member_id':'main'} if disk else {}))
        assert first.call('state',**route)['revision']==head
        assert 'Pair_second' in str(second.call('inspect',source_offset=6,expected_revision=head,**route))
        if interference=='consumer':assert 'Pair_second' in str(second.call('inspect',source_offset=12,expected_revision=head,**route))
        full_oracle(fixture,route)


def test_binding_schema_requires_fresh_admission_without_implicit_conversion(tmp_path):
    from amiga_reversing.tools import definition_append_current as primary
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,storage_backend='append-first')
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            current.store.commit({current.owner+primary.SEP+'layout':'accepted-program-family-v1'},expected=current.root_binding)
            head=current.store.head_bytes();size=current.store.data.stat().st_size
        with resources.operation(),pytest.raises(ValueError,match='fresh keyed append layout|fresh keyed append|fresh keyed.*layout'):
            append.open_current(fixture['root'],route,ROOT)
        assert current.store.head_bytes()==head and current.store.data.stat().st_size==size


def test_complete_generation_cannot_inherit_a_withdrawn_definition_owner(tmp_path,monkeypatch):
    import copy
    from tests.test_restore_authored_mutation_contract import scene
    from amiga_reversing.tools import definition_binding_program as bindings
    with scene(tmp_path,False,0,monkeypatch) as (c,route,base),resources.operation():
        current=append.open_current(c.fixture['root'],route,ROOT)
        plan,_=bindings.full_input(current.document(),current)
        generation=copy.deepcopy(plan.generation)
        chosen=next(symbol for symbol,ident in plan.ids.items()
            if bindings.binding(current,ident)[0]['group']==bindings.LABELS
            and any(u['symbol']==symbol and u['kind']==2 for u in generation['uses']))
        generation['uses']=[u for u in generation['uses'] if not (u['symbol']==chosen and u['kind']==3)]
        # e913's mandatory native-use guard can reject the omitted defining
        # role before the later retained-owner check. Both refuse publication;
        # neither missing-use output may become an accepted empty contribution.
        with pytest.raises(ValueError,match='incomplete native binding producer use coverage|withdrawn defining owner'):
            bindings.NativePlan(current.owner,generation,current.value('policy/custom_structs'),current,owns_definitions=True)
        assert current.store.binding(current.store.resolve()).revision==base


@pytest.mark.parametrize('domain',['declaration_value','presentation'])
def test_full_native_names_do_not_certify_unowned_contribution_domains(tmp_path,domain,monkeypatch):
    import copy
    from tests.test_restore_authored_mutation_contract import scene
    from amiga_reversing.tools import definition_binding_program as bindings
    with scene(tmp_path,False,0,monkeypatch) as (c,route,base),resources.operation():
        current=append.open_current(c.fixture['root'],route,ROOT);document=current.document()
        assert bindings.full_input(document)[0].complete_names
        changed=copy.deepcopy(document)
        if domain=='declaration_value':
            target=next(r['name'] for r in changed['source_globals']['labels'] if r.get('source_offset')==28)
            changed['source_globals']['declarations'].append({'kind':2,'name':'NativeAliasConsumer','expression':target})
        else:
            changed['source_presentation']['base_layout']['slots']=[{'name':'UnownedNativePresentationName'}]
        plan,_=bindings.full_input(changed)
        if domain=='declaration_value':assert any(u['kind']==2 and u['field']==1 for u in plan.generation['uses'])
        assert not plan.complete_names
        assert current.store.binding(current.store.resolve()).revision==base
