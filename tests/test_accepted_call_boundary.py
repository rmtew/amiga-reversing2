"""Accepted call inputs are semantic records, never reconstructed page layouts.

Normal active contexts publish complete owned outputs. Selected-work tests
keep narrower qualified cases distinct from explicit conservative boundaries.
"""
from amiga_reversing.tools import definition_owned_program as owned_program
import copy
import contextlib
import json
import shutil
import tempfile
import time
from pathlib import Path

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_routine_inputs as routines
from amiga_reversing.tools import source_definition_records as records
from tests.test_definition_call_inputs import call_routine


@contextlib.contextmanager
def normal_active_call(tmp_path, policy, disk, code=0):
    """A saved v4 view is migration input, not an extra normal edit route."""
    from tests.restore_workflow.fixture import ROOT, project_fixture, real_server
    from tests.test_restore_caller_session import MemberSession, normal_current
    text = (' SECTION code,code\n ORG $1000\n'
            ' movea.l 0(a3),a0\n bsr.w gate\n bsr.w consumer\n move.w 4(a2),d2\n rts\n'
            'consumer: move.w 4(a0),d0\n move.w 2(a1),d1\n rts\n gate: rts\n')
    from amiga_reversing.disasm.target_metadata import (TargetMetadata, target_metadata_json_payload,
        CustomStructMetadata, CustomStructFieldMetadata, EntryRegisterSeedMetadata,
        EntryRegisterSeedKind, TargetMetadataSeedOrigin, TargetMetadataReviewStatus)
    metadata = json.loads(dc.canonical(target_metadata_json_payload(TargetMetadata(target_type='raw_binary',
        entry_register_seeds=tuple(EntryRegisterSeedMetadata(entry_offset=r['entry_offset'], register=r['register'],
            kind=EntryRegisterSeedKind.STRUCT_PTR, struct_name=r['struct_name'], note=r['note'])
            for r in policy['entry_register_seeds']),
        custom_structs=tuple(CustomStructMetadata(name=r['name'], size=r['size'],
            fields=tuple(CustomStructFieldMetadata(**{**f, 'type':f['type'].upper(),
                'value_kind':'struct_pointer' if f.get('pointer_struct') else 'scalar'}) for f in r['fields']),
            seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS, review_status=TargetMetadataReviewStatus.SEEDED,
            citation='Public accepted call-boundary fixture.') for r in policy['custom_structs'])))))
    for role in metadata['entry_register_seeds']:
        if role['entry_offset']==10:role['entry_offset']=18
    metadata['entry_register_seeds'].append({**metadata['entry_register_seeds'][0],
        'register':'A2','struct_name':'Cell'})
    from tests.test_restore_caller_session import identity_summary
    contract=identity_summary();contract.update(entry_offset=18,function_summary_id='accepted_reader_effect',note='Public caller reader identity.')
    gate=copy.deepcopy(contract);gate.update(entry_offset=28,function_summary_id='accepted_input_gate')
    gate['inputs'].append({'location':{'kind':'register','register':'A0','width':4},'value_kind':'abi_pointer'})
    gate['results'].append({'kind':'identity_input','location':{'kind':'register','register':'A0','width':4},'input_index':1})
    for effect in gate['effects']['registers']['locations']:
        if effect['location']['register']=='A0':effect['effect']='preserved'
    gate['effects']['memory']={'state':'explicit','effects':[]};gate['effects']['escapes']={'state':'explicit','escapes':[]}
    metadata['function_summaries']=[contract,gate]
    metadata['seeded_code_labels']=[{'hunk':0,'addr':a,'name':n,'seed_origin':'manual_analysis',
        'review_status':'seeded','citation':'Public exact source entry.'} for a,n in ((0,'fixture_entry'),(18,'consumer'))]
    metadata['seeded_code_entrypoints']=[{'hunk':0,'addr':30+4*n,'name':f'unrelated_{n}',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Unrelated public code extent.'} for n in range(code)]
    text+=''.join(f'unrelated_{n}: moveq #{n%127},d3\n rts\n' for n in range(code))
    TargetMetadata.from_dict(metadata)
    with contextlib.ExitStack() as stack:
        if disk:
            from tests.test_disk_set import fixture as make_disk
            from tests.test_restore_region_disk import selected
            raw, _ = dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw', text, project_root=ROOT)
            directory = Path(tempfile.mkdtemp(prefix='call_boundary_', dir=ROOT/'targets'));directory.rmdir()
            _, target, paths, _ = make_disk(tmp_path, project_root=ROOT, target_name=directory.name,
                main_data=raw, main_text=text, main_metadata=metadata, return_offset=16)
            stack.callback(shutil.rmtree, target, ignore_errors=True)
            f = {'root': target, 'target': target.name, 'media_paths': paths, 'raw': raw, 'evidence_offset': 0}
        else:
            path = tmp_path/'active-call.s';path.write_text(text)
            f = stack.enter_context(project_fixture(source_path=path, metadata_fields=metadata))
        origin = stack.enter_context(real_server());client = MemberSession(origin, f)
        client.call('state', migrate_current_definitions=True,
                    **({'media_paths': f['media_paths']} if disk else {}))
        current = selected(f)[1] if disk else normal_current(f)
        saved = current.set_routine_source_inputs(start=18, end=28,
            from_call={'start': 0, 'site': 8}, expected_revision=current.revision)
        assert saved.value(routines.GROUP)[0]['call_context']['schema'] == 'nominal-direct-call-source-context-v4'
        f['call_contract']=contract
        f['gate_contract']=gate
        yield client, f, saved


def normal_edit(client, command, parameters, *, wait=True):
    row = client.call('inspect', source_offset=0)
    result = client.call('interpret', expected_revision=row['revision'], command_id=command,
        context=row.get('target_context', {'kind':'target'}) if command.startswith('target.') else row['commands']['context'],
        parameters=parameters, evidence={'reason':'Accepted active call lifecycle contract.',
            'evidence_refs':[row['locator']['row_key']]})
    return client.complete(result) if wait else result


def instruction_text(client,offset):
    return client.call('inspect',source_offset=offset)['instructions']['items'][0]['text']


@pytest.mark.parametrize('disk', [False, True])
def test_normal_active_call_lifecycle_composes_foreground(tmp_path, call_routine, disk, record_property):
    from threading import Event
    from unittest.mock import patch
    from tests.restore_workflow.cases import OperationRefusal, undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    from amiga_reversing.tools import definition_type_scopes as scopes
    with normal_active_call(tmp_path, call_routine.document()['policy'], disk) as (client, f, saved):
        assert 'Cell_value' in instruction_text(client,18)
        assert 'Other_value' not in instruction_text(client,22)
        before = client.ready()['revision']
        entered, release = Event(), Event()
        native = scopes.save
        def gated(*args, **kwargs):
            entered.set();assert release.wait(30)
            return native(*args, **kwargs)
        with patch.object(scopes, 'save', gated):
            pending = normal_edit(client, 'target.custom_struct_field.rename',
                {'struct_name':'Cell', 'offset':4, 'name':'renamed_value'}, wait=False)
            assert entered.wait(30)
            try:
                assert 'Cell_value' in instruction_text(client,18)
                note = normal_edit(client, 'comment.edit', {'text':'Independent active-call note.'})
                assert not release.is_set()
            finally:
                release.set()
            changed=client.complete(pending)
        assert client.ready()['revision'] == changed['revision']
        with fresh_server() as (origin, _):
            reopened = MemberSession(origin, f)
            assert 'Independent active-call note.' in instruction_text(reopened,0)
            assert 'Cell_renamed_value' in instruction_text(reopened,18)
            undo(reopened, changed['action'])
            undo(reopened, note['action'])
            assert reopened.ready()['revision'] == before
        record_property('active_call', {'disk':disk, 'normal_semantic_gate':'accepted',
            'legacy_prepare':saved.commit_profile,
            'requests':[{'operation':r['operation'], 'seconds':r['seconds'],
                'route_timing':r['route_timing']} for r in client.requests]})


@pytest.mark.parametrize('disk,code', [(False,0),(True,0),(False,64),(True,64)])
def test_normal_active_call_and_type_edit_share_one_authority(tmp_path, call_routine, disk, code,record_property):
    from tests.restore_workflow.cases import mutate, undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    with normal_active_call(tmp_path, call_routine.document()['policy'], disk,code) as (client, f, saved):
        before = client.ready()['revision']
        from tests.restore_workflow.scope import measured,set_phase
        owners=client.ready().get('owners',{})
        if disk:assert {'main','overlay','palette'}<=owners.keys()
        set_phase('normal_context_type_save')
        started=time.perf_counter()
        with measured(read_sets=True,allocation_counts=True) as observed_work:
            changed = normal_edit(client, 'target.custom_struct_field.rename',
                         {'struct_name': 'Cell', 'offset': 4, 'name': 'renamed_value'})
            durable=time.perf_counter()-started
            assert 'Cell_renamed_value' in instruction_text(client,12)
            usable=time.perf_counter()-started
        profile=changed['job']['reconciliation']
        assert profile['ordinary_work']['whole_owner_document_materialized'] is True
        assert profile['accepted_context_regions'][0]['native_allocator']['calls']>0
        gate=copy.deepcopy(f['gate_contract'])
        gate['results']=[r for r in gate['results'] if r['location']['register']!='A0']
        for effect in gate['effects']['registers']['locations']:
            if effect['location']['register']=='A0':effect['effect']='clobbered'
        context_removed=replace_call_effect(client,f,disk,gate)
        assert 'Cell_renamed_value' not in instruction_text(client,18)
        assert 'Cell_renamed_value' in instruction_text(client,12)
        assert normal_owner(f,disk).value(routines.GROUP)[0]['inputs']==[]
        with fresh_server() as (origin,_):
            withdrawn=MemberSession(origin,f)
            assert withdrawn.ready()['revision']==context_removed['revision']
            assert 'Cell_renamed_value' not in instruction_text(withdrawn,18)
            assert 'Cell_renamed_value' in instruction_text(withdrawn,12)
        clean_context_agreement(f,disk)
        context_rejoined=replace_call_effect(client,f,disk,f['gate_contract'])
        assert 'Cell_renamed_value' in instruction_text(client,18)
        contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for effect in contract['effects']['registers']['locations']:
            if effect['location']['register']=='A2':effect['effect']='clobbered'
        removed=replace_call_effect(client,f,disk,contract)
        assert 'Cell_renamed_value' not in instruction_text(client,12)
        assert 'Cell_renamed_value' in instruction_text(client,18)
        clean_context_agreement(f,disk)
        rejoined=replace_call_effect(client,f,disk,f['call_contract'])
        assert 'Cell_renamed_value' in instruction_text(client,12)
        clean_context_agreement(f,disk)
        row=client.call('inspect',source_offset=18,row_kind='label')
        command=next(c for c in row['commands']['commands'] if c['command_id']=='label.rename')
        from unittest.mock import patch
        from amiga_reversing.tools import source_symbol_program as symbols
        with patch.object(symbols,'save_rename',lambda *a,**k:pytest.fail('active region imports need complete source reconciliation')):
            renamed=client.complete(client.call('interpret',expected_revision=row['revision'],command_id='label.rename',
                context=command['target_context'],parameters={'name':'context_consumer'},
                evidence={'reason':'Rename the accepted context callee through its canonical source references.',
                    'evidence_refs':[row['locator']['row_key']]}))
        assert 'context_consumer' in instruction_text(client,8)
        rooted=normal_edit(client,'target.code.seed',{'hunk':0,'addr':16,'name':'caller_exit'})
        clean_context_agreement(f,disk)
        undo(client,rooted['action'])
        current=normal_owner(f,disk)
        contextual=client.call('inspect',source_offset=18)['instructions']['items'][0]['source_input_view']
        assert contextual['from_call']=={'start':0,'site':8} and contextual['memory_stack_platform']=='unknown'
        assert 'source_expression_ownership' not in current.manifest['groups']
        if disk:assert {k:v for k,v in client.ready()['owners'].items() if k!='main'}=={k:v for k,v in owners.items() if k!='main'}
        assert 'source_globals/symbol_program' in current.manifest['groups']
        for view in current.value(routines.GROUP):
            assert view['schema']==routines.REGION_SCHEMA
            assert not {'base_units','current_units','expression_owner'} & view.keys()
        proof=None
        import os
        if disk and code==0 and os.environ.get('RESTORE_CONTEXT_VERIFY')=='1':
            proof=client.call('verify',expected_revision=renamed['revision'])
            assert proof['exact'] and proof['coverage']['complete']
        with fresh_server() as (origin, _):
            reopened = MemberSession(origin, f)
            assert 'Cell_renamed_value' in instruction_text(reopened,18)
            undo(reopened,renamed['action'])
            undo(reopened,rejoined['action']);undo(reopened,removed['action'])
            undo(reopened,context_rejoined['action']);undo(reopened,context_removed['action'])
            undo(reopened, changed['action'])
            assert reopened.ready()['revision'] == before
        record_property('normal_context_lifecycle',{'disk':disk,'unrelated_routines':code,'durable_seconds':durable,
            'usable_seconds':usable,'changed':profile, 'independent_frozen_proof':proof,
            'work':{phase:{k:v for k,v in counters.items() if isinstance(v,(int,float,bool))}
                for phase,counters in observed_work.items() if isinstance(counters,dict)},
            'work_gate':'red: whole-owner preparation and publication remain',
            'requests':[{'operation':r['operation'],'seconds':r['seconds'],'route_timing':r['route_timing']} for r in client.requests]})


def active_effect_worker_allocations(work):
    """Allocation counters are thread-local; enabled elsewhere is not proof."""
    assert work.get('__coverage__',{}).get('worker_native_allocation_counts') is True
    jobs=[values for phase,values in work.items() if phase.endswith(':semantic_job')]
    assert len(jobs)==1
    job=jobs[0]
    assert job.get('native_allocation_counting_qualified')==1
    result={k:job.get(k) for k in ('native_allocation_images','native_allocation_calls','native_allocation_requested_bytes')}
    assert all(type(v) is int and v>0 for v in result.values())
    return result


def test_active_effect_allocation_witness_rejects_missing_and_wrong_thread_data():
    worker={'native_allocation_counting_qualified':1,'native_allocation_images':1,
        'native_allocation_calls':832,'native_allocation_requested_bytes':6100552}
    good={'__coverage__':{'worker_native_allocation_counts':True},'operation:semantic_job':worker}
    assert active_effect_worker_allocations(good)['native_allocation_calls']==832
    for field,value in [('native_allocation_calls',0),('native_allocation_requested_bytes',0),
                         ('native_allocation_counting_qualified',0),('native_allocation_images',None)]:
        bad=copy.deepcopy(good);bad['operation:semantic_job'][field]=value
        with pytest.raises(AssertionError):active_effect_worker_allocations(bad)
    for bad in ({}, {'__coverage__':good['__coverage__']},
                {**good,'another:semantic_job':worker}):
        with pytest.raises(AssertionError):active_effect_worker_allocations(bad)


@pytest.mark.parametrize('disk,code',[(False,0),(True,0),(False,64),(True,64)])
def test_normal_effect_withdrawal_rejoin_uses_affected_regions(tmp_path,call_routine,disk,code,record_property):
    """Real upstream and downstream effects, not spelling or prepare-only work."""
    from unittest.mock import patch
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.cases import undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    from amiga_reversing.tools import definition_components as cc
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        before=client.ready()['revision'];samples=[];actions=[];documents=[]
        # Pin the actual closure prerequisite before timing ordinary writes.
        # These are the SAME admitted definitions used below: do not replace
        # unknown memory/escape with an empty effect merely to pass work gates.
        from amiga_reversing.tools import definition_region_storage as regions,definition_policy_records as policies
        boundary_started=time.perf_counter()
        current=normal_owner(f,disk);view=current.value(routines.GROUP)[0]
        policies.check_reads(current,view['entry_definition']['policy_inputs']['reads'])
        policy=policies.selection(current,view['entry_definition']['policy_inputs']['selectors'])
        contracts={r['entry_offset']:r for r in policy['function_summaries']}
        assert contracts[18]['effects']['memory']=={'state':'unknown'}
        assert contracts[18]['effects']['escapes']=={'state':'unknown'}
        regions._closed_call_contract(contracts[28],contracts[28])
        with pytest.raises(regions.scopes.WiderAnalysisRequired,match='unknown memory/escape call effect'):
            regions._closed_call_contract(contracts[18],contracts[18])
        lookups=[json.loads(r['semantic_inputs_json']) for r in policies.entry_lookup_provenance(current,[view])['rows']]
        opaque=[r for r in lookups if r['consumer']==8]
        assert len(opaque)==1 and opaque[0]['target']==18
        assert not opaque[0]['invalid'] and not opaque[0]['complete_for_retraction']
        dll,_=routines._pin_decoder(current.manifest['header']['backend_sha256'])
        header=current.manifest['header'];roles=regions.scopes.nominal_inputs(policy['entry_register_seeds'],0)
        callee=regions.evaluate(header,current.raw,{'start':18,'end':28,'source_owner':header['member'],'policy':policy},
            regions.selected_units(current,18,28),policy,policy,view['inputs'],view['inputs'],[],[],dll,view=current)
        assert callee.native['storage']['complete'] and callee.native['storage']['cells']==[]
        callee.canonical(current)
        # A readonly contextual body is NOT an admitted callable effect. All
        # caller sites/expressions are owned, yet the existing native solver
        # refuses its unknown imported memory/escape boundary before publishing.
        with pytest.raises(regions.scopes.WiderAnalysisRequired,match='region source bundle requires wider analysis'):
            regions.evaluate(header,current.raw,{'start':0,'end':18,'source_owner':header['member'],'policy':policy},
                regions.selected_units(current,0,18),policy,policy,roles,roles,[],[],dll,view=current)
        assert normal_owner(f,disk).revision==current.revision
        record_property('active_effect_closure',{'disk':disk,'unrelated_routines':code,
            'callee_source_contribution':callee.native['storage'],'declared_effects':contracts[18]['effects'],
            'actual_call_lookups':lookups,'native_caller_result':'refused: unresolved storage/call effect boundary',
            'entry_recipe':'readonly callee source/name ownership; no caller plus entry-reader contribution',
            'contracts_strengthened':False,'head_unchanged_by_probe':True,
            'untimed_boundary_witness_seconds':time.perf_counter()-boundary_started})
        original=cc.CurrentDefinitions.document
        def materialized(current,*a,**k):
            documents.append(current.revision);return original(current,*a,**k)
        for which,register,consumer in [('gate_contract','A0',18),('call_contract','A2',12)]:
            killed=copy.deepcopy(f[which]);killed['results']=[r for r in killed['results'] if r['location']['register']!=register]
            for r in killed['effects']['registers']['locations']:
                if r['location']['register']==register:r['effect']='clobbered'
            for state,contract in [('withdraw',killed),('rejoin',f[which])]:
                set_phase('effect_'+which+'_'+state);started=time.perf_counter();prior=len(documents)
                accepted=[];complete=client.complete
                def observe_accepted(value):
                    accepted.append(time.perf_counter()-started)
                    return complete(value)
                with measured(read_sets=True,allocation_counts=True) as work,patch.object(cc.CurrentDefinitions,'document',materialized),patch.object(client,'complete',observe_accepted):
                    result=replace_call_effect(client,f,disk,contract)
                    durable=time.perf_counter()-started
                    assert ('Cell_admitted_value' in instruction_text(client,consumer))==(state=='rejoin')
                    assert 'Cell_admitted_value' in instruction_text(client,12 if consumer==18 else 18)
                    usable=time.perf_counter()-started
                assert len(accepted)==1
                allocation=active_effect_worker_allocations(work)
                actual=policies.selected(normal_owner(f,disk),'function_summaries','direct:00000000:00000012:')
                assert len(actual)==1 and actual[0]['effects']['memory']=={'state':'unknown'}
                assert actual[0]['effects']['escapes']=={'state':'unknown'}
                actions.append(result['action'])
                samples.append({'unknown_memory_escape_preserved':True,'effect':which,'state':state,
                    'foreground_accepted_seconds':accepted[0],'durable_seconds':durable,'usable_seconds':usable,
                    'worker_native_allocation':allocation,
                    'allocation_scope':'Existing worker-thread observer around the actual semantic save; instrumented project C requests, not all server/CLI/Python/libc allocations or live/peak bytes',
                    'whole_owner_documents':len(documents)-prior,'profile':result['job']['reconciliation'],
                    'region_preflight_refusal':result['job'].get('region_preflight_refusal'),
                    'bounded_preflight_refusal':result['job'].get('bounded_preflight_refusal'),
                    'work':{p:{k:v for k,v in values.items() if isinstance(v,(int,float,bool))}
                        for p,values in work.items()}})
                clean_context_agreement(f,disk)  # Independent full oracle, untimed.
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert 'Cell_admitted_value' in instruction_text(reopened,18)
            assert 'Cell_admitted_value' in instruction_text(reopened,12)
            for action in reversed(actions):undo(reopened,action)
            assert reopened.ready()['revision']==before
        record_property('effect_region_work',{'disk':disk,'unrelated_routines':code,'samples':samples})
        assert all(s['whole_owner_documents']==0 for s in samples),'effect transaction materialized whole owner'
        assert all(s['profile']['ordinary_work']['whole_owner_document_materialized'] is False for s in samples)


def test_complete_active_caller_still_requires_owned_source_admission(tmp_path,call_routine):
    """A complete native solve alone must not authorize a context publication."""
    from amiga_reversing.tools import definition_region_storage as regions,definition_type_scopes as scopes
    from amiga_reversing.tools.source_symbol_program import resolved
    with normal_active_call(tmp_path,call_routine.document()['policy'],False) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,False);base=client.ready()['revision'];document=resolved(current.document())
        # This is an explicit candidate definition in a native control, not
        # evidence to strengthen the saved unknown contract or mutate HEAD.
        for contract in document['policy']['function_summaries']:
            contract['effects'].update(memory={'state':'explicit','effects':[]},escapes={'state':'explicit','escapes':[]})
        units=regions.selected_units(current,0,18)
        roles=scopes.nominal_inputs(document['policy']['entry_register_seeds'],0)
        dll,_=routines._pin_decoder(document['backend_sha256'])
        result=regions.evaluate(document,current.raw,{'start':0,'end':18,'source_owner':document['member'],
            'policy':document['policy']},units,document['policy'],document['policy'],roles,roles,[],[],dll,view=current)
        assert result.native['storage']['complete'] and not result.native['storage']['cells']
        # Native sparse DTOs omit the zero source coordinate. Its ownership is
        # valid; missing source-site expression reservations still refuse.
        assert any('source_offset' not in r for r in result.native['canonical_programs'][0]['globals']['expressions'])
        # Reproduce the historical absent-ownership representation without
        # changing saved authority. Even a valid native result must not fill it
        # in, guess it from offsets, or authorize publication from rendered text.
        from unittest.mock import patch
        group=current.manifest['groups']['source_globals/expressions']
        cls=type(group['chunks']);original=cls.get;root=group['chunks'].descriptor
        def omitted(chunks,key,*args):
            return None if chunks.descriptor==root and key=='field:00000000:00000000' else original(chunks,key,*args)
        with patch.object(cls,'get',omitted):
            with pytest.raises(scopes.WiderAnalysisRequired,match='expression ownership needs admission'):
                result.canonical(current)
        assert client.ready()['revision']==base


@pytest.mark.parametrize('disk,code',[(False,0),(True,0),(False,64),(True,64)])
def test_active_admission_owns_complete_source_sites(tmp_path,call_routine,disk,code,record_property):
    from amiga_reversing.tools import definition_region_storage as regions
    from amiga_reversing.tools.source_symbol_program import resolved
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        from amiga_reversing.tools import definition_owned_program as owned_program
        current=normal_owner(f,disk);primary=owned_program.present(current)
        group=current.manifest['groups'][owned_program.GROUP if primary else 'source_globals/expressions']
        record_property('active_site_admission',{'disk':disk,'unrelated_routines':code,
            'header':{k:v for k,v in group.items() if k not in ('chunks','order')},
            'index_root_bytes':getattr(group['chunks'],'descriptor',{}).get('size'),
            'admitted_sites':sum('source_site_size' in d for d in group['chunks'].values()) if primary else sum(k.startswith('field:') for k in group['chunks']),
            'descriptor_serialized_bytes':len(dc.canonical(dict(group['chunks'].items())))})
        assert group.get('schema')==owned_program.SCHEMA if primary else group.get('source_site_schema')=='accepted-instruction-source-sites-v1'
        view=current.value(routines.GROUP)[0]
        producer=regions.selected_units(current,view['request']['start'],view['producer_end'])
        from unittest.mock import patch
        from amiga_reversing.tools.definition_components import CurrentDefinitions
        read=CurrentDefinitions._borrow_value
        def selected_only(owner,name,*args,**kwargs):
            if name in {'policy/'+k for k in records.AcceptedCallBoundary.POLICY}:
                raise AssertionError('admitted entry reconstructed a whole policy family')
            return read(owner,name,*args,**kwargs)
        with patch.object(CurrentDefinitions,'_borrow_value',selected_only):
            selected=records.AcceptedCallBoundary.current(current,producer,(view['start'],view['end']),
                definition=view['entry_definition'])
        named=resolved(current.document())
        portable=records.AcceptedCallBoundary.document(named,regions._units(named,view['request']['start'],view['producer_end']),(view['start'],view['end']),
            definition=view['entry_definition'])
        assert selected.subject==portable.subject
        dll,_=routines._pin_decoder(current.manifest['header']['backend_sha256'])
        result=selected.solve(current.raw,dll)
        assert result['inputs']==portable.solve(current.raw,dll)['inputs']
        record_property('accepted_entry_provider',{**result['accepted_boundary_work'],
            'owned_native_arenas':{k:v for k,v in result.items() if k.endswith('_arena_owned_bytes')},
            'native_original_copy_bytes':result.get('original_copy_bytes')})
        assert result['original_copy_bytes']==0
        wrong=copy.deepcopy(view['entry_definition'])
        wrong['identity']['binding']['member']='same-address-overlay'
        with pytest.raises(ValueError,match='owner/coordinates'):
            records.AcceptedCallBoundary.current(current,producer,(view['start'],view['end']),definition=wrong)
        absent=copy.deepcopy(view['entry_definition']);absent['policy_inputs'].pop('reads')
        with pytest.raises(regions.scopes.WiderAnalysisRequired,match='current-definition admission'):
            records.AcceptedCallBoundary.current(current,producer,(view['start'],view['end']),definition=absent)
        omitted=copy.deepcopy(view['entry_definition'])
        from amiga_reversing.tools import definition_policy_records as policies
        omitted['policy_inputs']['selectors']['custom_structs']['keys']=[]
        omitted['policy_inputs']['reads']=policies.bind_reads(current.manifest['groups'],omitted['policy_inputs']['selectors'])
        with pytest.raises(ValueError,match='admitted entry definition changed'):
            records.AcceptedCallBoundary.current(current,producer,(view['start'],view['end']),definition=omitted)
        units=regions.selected_units(current,0,18)
        for unit in units:
            descriptor=owned_program.source_site(current,0,unit['source_offset']) if primary else group['chunks'].get(f"field:00000000:{unit['source_offset']:08x}")
            assert descriptor and descriptor['source_site_size']==unit['source_size']
            assert set(descriptor['source_symbol_rows'])=={f'1:{n}' for n in range(4)}
        document=resolved(current.document())
        for contract in document['policy']['function_summaries']:
            contract['effects'].update(memory={'state':'explicit','effects':[]},escapes={'state':'explicit','escapes':[]})
        roles=regions.scopes.nominal_inputs(document['policy']['entry_register_seeds'],0)
        dll,_=routines._pin_decoder(document['backend_sha256'])
        proposal=regions.evaluate(document,current.raw,{'start':0,'end':18,'source_owner':document['member'],
            'policy':document['policy']},units,document['policy'],document['policy'],roles,roles,[],[],dll,view=current)
        projected=proposal.canonical(current)
        assert projected['owned_output']['source_sites']==len(units)
        if not disk and code==0:
            snapshot,_=current._source_snapshot(current.original)
            routines.validate_call_contexts(snapshot)
            for missing in ('report','final_lookup'):
                value=copy.deepcopy(snapshot)
                if missing=='report':value.pop('source_dependencies')
                else:value['source_dependencies']['rows']=[r for r in value['source_dependencies']['rows'] if r['consumer']!=view['request']['site']]
                with pytest.raises(ValueError,match='stale or incompatible accepted region'):
                    routines.validate_call_contexts(value)
            # Actual producer omission, not an empty diagnostics default: a
            # branch expression cannot disappear merely because typed solve
            # still yields the same registers and original instruction bytes.
            from amiga_reversing.tools import source_symbol_program as symbols
            source_imports=owned_program.SelectedSourceInputs.globals
            def omit_physical(inputs,*args):
                globals_,keep=source_imports(inputs,*args)
                rows=[globals_.expressions[n] for n in range(globals_.expression_count)
                      if globals_.expressions[n].source_offset!=8]
                expressions=(records.Expression*len(rows))(*rows)
                value=records.Globals.from_buffer_copy(globals_)
                value.expressions=expressions;value.expression_count=len(rows)
                return value,(*keep,expressions,value)
            with patch.object(owned_program.SelectedSourceInputs,'globals',omit_physical):
                omitted=regions.evaluate(document,current.raw,{'start':0,'end':18,'source_owner':document['member'],
                    'policy':document['policy']},units,document['policy'],document['policy'],roles,roles,[],[],dll,view=current)
                with pytest.raises(ValueError,match='expression baseline differs'):
                    omitted.canonical(current)
        record_property('active_caller_owned_capture',{k:v for k,v in proposal.native.items()
            if k not in ('canonical_programs','instructions','baseline_dependencies','candidate_dependencies')})
        assert result['accepted_boundary_work']['native_allocation_calls'] <= 49
        assert result['accepted_boundary_work']['native_allocation_requested_bytes'] <= 466630


def normal_owner(f,disk):
    if disk:
        from tests.test_restore_region_disk import selected
        return selected(f)[1]
    from tests.test_restore_caller_session import normal_current
    return normal_current(f)


def replace_call_effect(client,f,disk,contract,*,wait=True,known_summary_id=None):
    # Existing strict witnesses retain their auxiliary lookup. A normal client
    # that already owns the authored ID need not open a Python store to find it.
    prior_id=known_summary_id
    if prior_id is None:
        prior_id=next(r for r in normal_owner(f,disk).value('policy/function_summaries') if r['entry_offset']==contract['entry_offset'])['function_summary_id']
    row=client.call('inspect',source_offset=12)
    context=row.get('target_context',{'kind':'target'})
    evidence={'reason':'Replace the declared register effect and its actual caller reader atomically.',
              'evidence_refs':[row['locator']['row_key']]}
    pending=client.call('interpret_batch',expected_revision=row['revision'],entries=[
        {'command_id':'target.function_summary.remove','context':context,'parameters':{'function_summary_id':prior_id},'evidence':evidence},
        {'command_id':'target.function_summary.add','context':context,'parameters':contract,'evidence':evidence}])
    if not wait:return pending
    result=client.complete(pending)
    return {**result,'action':result['actions'][0]}


@pytest.mark.parametrize('disk',[False,True])
def test_normal_context_stale_call_conflict_and_import_refusals(tmp_path,call_routine,disk):
    from threading import Event
    from unittest.mock import patch
    from amiga_reversing.tools import definition_type_scopes as scopes
    from amiga_reversing.tools.definition_revisions import RevisionStore
    from tests.restore_workflow.cases import undo
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        admitted=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'renamed_value'})
        base=client.ready()['revision'];entered,release=Event(),Event();native=scopes.region_bundle
        def gate(*a,**kw):
            if not entered.is_set():entered.set();assert release.wait(30)
            return native(*a,**kw)
        clobber=copy.deepcopy(f['call_contract']);clobber['results']=[]
        for e in clobber['effects']['registers']['locations']:
            if e['location']['register']=='A2':e['effect']='clobbered'
        with patch.object(scopes,'region_bundle',gate):
            pending=replace_call_effect(client,f,disk,clobber,wait=False)
            assert entered.wait(30)
            try:
                distinct=copy.deepcopy(clobber)
                for effect in distinct['effects']['registers']['locations']:
                    if effect['location']['register']=='A3':effect['effect']='preserved'
                competing=replace_call_effect(client,f,disk,distinct)
                assert not release.is_set()
            finally:release.set()
            state=client.call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10)
            assert state['job']['status']=='failed' and state['job']['outcome']=='conflict',state['job']
            assert state['job']['discarded_work']==1 and state['job']['retried_work']==0
        assert 'Cell_renamed_value' not in instruction_text(client,12)
        current=normal_owner(f,disk);doc=current.document()
        accepted=next(r for r in doc['policy']['function_summaries'] if r['entry_offset']==18)
        assert next(e for e in accepted['effects']['registers']['locations']
            if e['location']['register']=='A3')['effect']=='preserved'
        for bad in ('owner','contribution','policy','output','roles','alias','malformed'):
            value=copy.deepcopy(doc);view=value[routines.GROUP][0]
            if bad=='owner':view['dependencies']['member']='same-address-overlay'
            elif bad=='contribution':view.pop('contribution')
            elif bad=='policy':value['policy']['function_summaries'][0]['note']='Changed accepted input.'
            elif bad=='roles':view['inputs']=[]
            elif bad=='malformed':view['request']=None
            elif bad=='alias':
                value['policy']['execution_views']=[{'source_start':0,'source_end':len(current.raw),
                    'base_addr':0x3000,'runtime_view_provenance':'configured'}]
                # Canonical policy identity alone is insufficient. The actual
                # region runtime/import validator must still reject this alias.
                value['source_globals']['symbol_program']['policy_binding']={
                    'schema':'source-policy-keys-v1','fields':{k:dc.sha(dc.canonical(v))
                        for k,v in value['policy'].items() if k!='entry_comments'}}
                value['source_definition_admission_sha256']=dc.sha(dc.canonical({k:value[k]
                    for k in ('source_globals','source_selections','source_presentation')}))
            else:view['output_sha256']='0'*64
            value['admission_policy_sha256']=dc.sha(dc.canonical(value['policy']));value=dc.seal(value)
            with pytest.raises(ValueError):RevisionStore(tmp_path/('refuse-'+bad)).import_current(value,current.original,expected_parent=None)
        undo(client,competing['action']);assert client.ready()['revision']==base
        undo(client,admitted['action'])


def clean_context_agreement(f,disk):
    from amiga_reversing.tools import definition_region_storage as regions,source_symbol_program as symbols
    from tests.restore_workflow.cases import canonical_source_graph,assert_control_definition_equivalence
    current=normal_owner(f,disk);saved=current.document()
    clean,artifact,_=dc.migrate(current.original,saved['policy'],member=saved['member'],source_revision='public-full-context-oracle',
        load_address=saved['context']['load_address'],entry_address=saved['context']['entry_address'],capture_source_definitions=True)
    artifact.close()
    if 'disk_owner_binding' in saved:clean['disk_owner_binding']=saved['disk_owner_binding']
    clean[routines.GROUP]=[{k:v[k] for k in ('schema','start','end','request','dependencies')} for v in saved[routines.GROUP]]
    clean=regions.project_contexts(clean,current.raw)
    clean['source_definition_admission_sha256']=dc.sha(dc.canonical({k:clean[k] for k in ('source_globals','source_selections','source_presentation')}))
    clean=dc.seal(clean)
    clean=symbols.capture(clean)
    a,b=canonical_source_graph(saved),canonical_source_graph(clean)
    for key in ('source_globals','source_selections','source_presentation'):assert a[key]==b[key],key
    assert_control_definition_equivalence(saved['definitions'],clean['definitions'])
    from collections import Counter
    assert Counter(map(dc.canonical,saved['source_dependencies']['rows']))==Counter(map(dc.canonical,clean['source_dependencies']['rows']))


def test_call_boundary_has_one_cold_and_current_meaning(call_routine):
    current = call_routine
    units = routines._call_units(current, {"start": 0, "site": 4})
    boundary = records.AcceptedCallBoundary.current(current, units, (10, 20))
    portable = records.AcceptedCallBoundary.document(current.document(), units, (10, 20))
    assert boundary.subject == portable.subject
    dll, _ = routines._pin_decoder(current.manifest['header']['backend_sha256'])
    assert boundary.solve(current.raw, dll)['inputs'] == [
        {'register': 'A0', 'struct_name': 'Cell'},
        {'register': 'A3', 'struct_name': 'Container'}]
    changed = current.document()
    changed['policy']['entry_register_seeds'][0]['struct_name'] = 'Other'
    assert records.AcceptedCallBoundary.document(changed, units, (10, 20)).subject != boundary.subject
    changed = current.document()
    changed['member'] = 'same-address-overlay'
    assert records.AcceptedCallBoundary.document(changed, units, (10, 20)).subject != boundary.subject


def test_region_complete_unknown_entry_retracts_policy_seeded_fields(call_routine):
    from amiga_reversing.tools import definition_region_storage as regions
    current=call_routine;doc=current.document();units=routines._units(current,10,20)
    roles=[{'register':'A0','struct_name':'Cell'},{'register':'A1','struct_name':'Other'}]
    region={'start':10,'end':20,'source_owner':doc['member'],'policy':doc['policy']}
    dll,_=routines._pin_decoder(doc['backend_sha256'])
    result=regions.evaluate(doc,current.raw,region,units,doc['policy'],doc['policy'],roles,[],[],[],dll).native
    assert len(result['baseline_globals']['expressions'])==2
    assert result['candidate_globals']['expressions']==[]
    assert all(not u['instruction_definition']['display_operands'][0]['symbol_ref'].get('name','')
        for u in result['instructions'][:2])


def test_context_refuses_unrepresented_entry_contract_source(call_routine,tmp_path):
    from amiga_reversing.tools import definition_region_storage as regions
    policy=call_routine.document()['policy']
    policy['entry_register_seeds']=[r for r in policy['entry_register_seeds'] if r['register']!='A0']
    policy['function_summaries']=[{'function_summary_id':'external_cell_input','hunk':0,'callable_kind':'direct',
        'entry_offset':10,'inputs':[{'location':{'kind':'register','register':'A0','width':4},
            'value_kind':'struct_ptr','struct_name':'Cell'}],'results':[],
        'effects':{'schema_version':1,'registers':{'state':'unknown'},'memory':{'state':'unknown'},'escapes':{'state':'unknown'}},
        'note':'A separate full-analysis entry contract; not an offered source role.'}]
    doc,artifact,_=dc.migrate(call_routine.original,policy,member='missing-entry-import',source_revision='public',
        load_address=0,entry_address=0,capture_source_definitions=True)
    artifact.close()
    assert any(r.get('expression')=='Cell_value' for r in doc['source_globals']['expressions'])
    doc[routines.GROUP]=[{'schema':routines.REGION_SCHEMA,'start':10,'end':20,
        'request':{'start':0,'site':4},'dependencies':regions.binding(doc)}]
    with pytest.raises(ValueError,match='complete baseline source imports'):
        regions.project_contexts(doc,call_routine.raw)


def test_call_boundary_consumes_real_intermediate_effects(call_routine, record_property):
    # The first BSR calls gate; the second BSR supplies the consumer context.
    # Same transfer as full analysis: an unproved intermediate call destroys
    # A0; an explicitly preserved A0 survives. No concrete pointee is supplied.
    raw = bytes.fromhex('206b00006100000e610000044e75302800044e754e75')
    policy = copy.deepcopy(call_routine.document()['policy'])
    policy['entry_register_seeds'] = [policy['entry_register_seeds'][0],
        {**policy['entry_register_seeds'][1], 'entry_offset': 14}]
    summary = {'function_summary_id': 'accepted_gate', 'hunk': 0, 'callable_kind': 'direct', 'entry_offset': 20,
        'inputs': [{'location': {'kind': 'register', 'register': 'A0', 'width': 4},
                    'value_kind': 'abi_pointer'}],
        'results': [{'kind': 'identity_input',
                     'location': {'kind': 'register', 'register': 'A0', 'width': 4}, 'input_index': 0}],
        'effects': {'schema_version': 1,
            'registers': {'state': 'explicit', 'locations': [
                {'location': {'kind': 'register', 'register': f'{kind}{i}', 'width': 4},
                 'effect': 'preserved' if kind == 'A' and i in (0, 7) else 'clobbered'}
                for kind in ('D', 'A') for i in range(8)]},
            'memory': {'state': 'explicit', 'effects': []}, 'escapes': {'state': 'explicit', 'escapes': []}}}
    policy['function_summaries'] = [summary]
    path = call_routine.original.parent / 'calls.bin'
    path.write_bytes(raw)
    doc, artifact, _ = dc.migrate(path, policy, member='calls', source_revision='public',
        load_address=0, entry_address=0, capture_source_definitions=True)
    artifact.close()
    units = [u for u in doc['source_selections'] if u['source_offset'] <= 8]
    boundary = records.AcceptedCallBoundary.document(doc, units, (14, 20))
    dll, _ = routines._pin_decoder(doc['backend_sha256'])
    # Executable old-input control: the historical types-only preparation
    # cannot transport this real intermediate call's accepted identity effect.
    with pytest.raises(ValueError, match='wider input/effect boundary'):
        routines._native_call(raw, units, policy['custom_structs'], boundary.value['roots'], dll)
    result = boundary.solve(raw, dll)
    assert result['inputs'] == [{'register': 'A0', 'struct_name': 'Cell'}]
    record_property('intermediate_call', {'nodes':result['nodes'], 'visits':result['visits'],
        'boundary_work':result['accepted_boundary_work']})
    unknown = copy.deepcopy(doc)
    unknown['policy']['function_summaries'] = []
    absent = records.AcceptedCallBoundary.document(unknown, units, (14, 20))
    assert absent.subject != boundary.subject
    with pytest.raises(ValueError, match='wider input/effect boundary'):
        absent.solve(raw, dll)
    clobbered = copy.deepcopy(doc)
    clobbered['policy']['function_summaries'][0]['results'] = []
    clobbered['policy']['function_summaries'][0]['effects']['registers']['locations'][8]['effect'] = 'clobbered'
    assert records.AcceptedCallBoundary.document(clobbered, units, (14, 20)).solve(raw, dll)['inputs'] == []


def test_call_boundary_rejects_changed_bytes_and_engine(call_routine):
    current = call_routine
    units = routines._call_units(current, {'start': 0, 'site': 4})
    boundary = records.AcceptedCallBoundary.current(current, units, (10, 20))
    dll, _ = routines._pin_decoder(current.manifest['header']['backend_sha256'])
    bad = bytearray(current.raw);bad[-1] ^= 1
    with pytest.raises(ValueError, match='original binding'):
        boundary.solve(bytes(bad), dll)
    bad = current.document();bad['backend_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='executed engine'):
        records.AcceptedCallBoundary.document(bad, units, (10, 20)).solve(current.raw, dll)


def test_portable_call_validation_rejects_omitted_producer_head(call_routine):
    from tests.test_definition_call_inputs import derive
    document = derive(call_routine).document()
    document['source_selections'] = [u for u in document['source_selections'] if u['source_offset'] != 0]
    with pytest.raises(ValueError, match='stale or incompatible call'):
        routines.validate_call_contexts(document)


def test_call_input_does_not_authorize_legacy_outside_reader_publication(call_routine, tmp_path):
    """Input transport is not complete region/call output ownership."""
    from amiga_reversing.tools.definition_revisions import RevisionStore
    # Consumer now calls the outside reader instead of owning its instruction.
    raw = bytes.fromhex('206b0000610000044e7530280004610000044e75322900024e75')
    original = tmp_path/'outside-call.bin';original.write_bytes(raw)
    doc, artifact, _ = dc.migrate(original, call_routine.document()['policy'], member='outside-call',
        source_revision='public', load_address=0, entry_address=0, capture_source_definitions=True)
    artifact.close()
    current = RevisionStore(tmp_path/'outside-store').import_current(doc, original, expected_parent=None)
    units = routines._call_units(current, {'start':0, 'site':4})
    boundary = records.AcceptedCallBoundary.current(current, units, (10,20))
    dll, _ = routines._pin_decoder(doc['backend_sha256'])
    assert {'register':'A0', 'struct_name':'Cell'} in boundary.solve(current.raw, dll)['inputs']
    with pytest.raises(ValueError, match='routine source inputs refused'):
        current.set_routine_source_inputs(start=10, end=20, from_call={'start':0, 'site':4},
            expected_revision=current.revision)
    assert current.store.resolve_head() == current.revision


@pytest.mark.parametrize('disk,code', [(False,0), (False,64), (True,0), (True,64)])
def test_current_call_input_work_is_visible_on_admitted_owner(tmp_path, disk, code, record_property):
    from tests.test_restore_owner_label_control import admitted_owner
    from tests.restore_workflow.scope import measured, set_phase
    with admitted_owner(tmp_path, disk, code=code) as (client, f, current, start, admission):
        set_phase('accepted_call_input')
        began = time.perf_counter()
        with measured(read_sets=True, allocation_counts=True) as work:
            units = routines._call_units(current, {'start':0, 'site':14})
            boundary = records.AcceptedCallBoundary.current(current, units, (24,30))
            dll, _ = routines._pin_decoder(current.manifest['header']['backend_sha256'])
            result = boundary.solve(current.raw, dll)
        assert {'register':'A2', 'struct_name':'Pair'} in result['inputs']
        assert result['accepted_boundary_work']['producer_rows'] > 0
        assert result['accepted_boundary_work']['native_allocation_calls'] > 0
        record_property('admitted_call_input', {'disk':disk, 'unrelated_routines':code,
            'admission_seconds':admission, 'preparation_seconds':time.perf_counter()-began,
            'work':work, 'boundary_work':result['accepted_boundary_work'],
            'normal_active_context_qualified':False})


@pytest.mark.parametrize('disk,code', [(False,0),(True,0),(False,64),(True,64)])
def test_admitted_context_edit_uses_selected_region_inputs(tmp_path,call_routine,disk,code,record_property):
    """Migration is setup; the ordinary next save must use accepted region rows."""
    from unittest.mock import patch
    from amiga_reversing.tools import definition_components as components,source_symbol_program as symbols
    from tests.restore_workflow.cases import undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    from tests.restore_workflow.scope import measured,set_phase
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        admission_started=time.perf_counter()
        admitted=normal_edit(client,'target.custom_struct_field.rename',
            {'struct_name':'Cell','offset':4,'name':'admitted_value'})
        admission_seconds=time.perf_counter()-admission_started
        before=client.ready()['revision'];owner=normal_owner(f,disk)
        entry_before=owner.manifest['groups'][routines.GROUP]
        proofs={k:owner.manifest['groups'][k] for k in owner.manifest['groups'].selected_names(
            lambda k:k.startswith(('source_type_inputs/','source_routine_boundaries/')))}
        caller_before=owner.view().query(12,expected_revision=owner.revision)['instruction_evidence']
        set_phase('selected_context_save')
        with patch.object(components.CurrentDefinitions,'document',side_effect=AssertionError('whole owner document on admitted region save')), \
             patch.object(symbols,'resolved',side_effect=AssertionError('whole symbol resolution on admitted region save')), \
             patch.object(records.AcceptedCallBoundary,'document',side_effect=AssertionError('whole call policy-family copy on admitted region save')):
            started=time.perf_counter()
            with measured(read_sets=True,allocation_counts=True) as work:
                changed=normal_edit(client,'target.custom_struct_field.rename',
                    {'struct_name':'Cell','offset':4,'name':'selected_value'})
                durable=time.perf_counter()-started
                assert 'Cell_selected_value' in instruction_text(client,18)
                assert 'Cell_selected_value' in instruction_text(client,12)
                usable=time.perf_counter()-started
            after=normal_owner(f,disk)
            assert after.manifest['groups'][routines.GROUP]==entry_before
            assert {k:after.manifest['groups'][k] for k in proofs}==proofs
            assert after.view().query(12,expected_revision=after.revision)['instruction_evidence']==caller_before
            profile=changed['job']['reconciliation']
            assert profile['ordinary_work']['whole_owner_document_materialized'] is False
            assert profile['ordinary_work']['accepted_cfg_input_instructions']==3
            assert profile['accepted_region_work'][0]['nodes']==3
            assert profile['accepted_region_work'][0]['original_copy_bytes']==0
        clean_context_agreement(f,disk)
        proof=None;proof_seconds=None
        import os
        if disk and code==0 and os.environ.get('RESTORE_CONTEXT_SELECTED_VERIFY')=='1':
            proof=client.call('verify',expected_revision=changed['revision'])
            proof_seconds=client.requests[-1]['seconds']
            assert proof['exact'] and proof['coverage']['complete']
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert 'Cell_selected_value' in instruction_text(reopened,18)
            assert 'Cell_selected_value' in instruction_text(reopened,12)
            undo(reopened,changed['action']);assert reopened.ready()['revision']==before
            assert 'Cell_admitted_value' in instruction_text(reopened,18)
            # Move the native alphabetical symbol order across SIZEOF. Identity
            # and uses, not incidental declaration spelling order, own the proof.
            reordered=normal_edit(reopened,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'Aardvark'})
            assert reordered['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
            assert 'Cell_Aardvark' in instruction_text(reopened,18)
            clean_context_agreement(f,disk)
            undo(reopened,reordered['action']);assert reopened.ready()['revision']==before
        record_property('selected_context',{'disk':disk,'unrelated_routines':code,
            'admission_seconds':admission_seconds,'durable_seconds':durable,'usable_seconds':usable,
            'foreground_seconds':next(r['seconds'] for r in client.requests if r['operation']=='interpret' and r.get('result',{}).get('job',{}).get('job_id')==changed['job']['job_id']),
            'profile':changed['job']['reconciliation'],'work':work,'independent_frozen_proof':proof,'independent_frozen_proof_seconds':proof_seconds})
        undo(client,admitted['action'])


@pytest.mark.parametrize('disk', [False,True])
def test_selected_entry_import_composes_annotation_and_refuses_changed_caller(tmp_path,call_routine,disk):
    from threading import Event
    from unittest.mock import patch
    from amiga_reversing.tools import definition_region_storage as regions
    from tests.restore_workflow.cases import undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        admitted=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];entry=regions.evaluate
        for conflict in (False,True):
            entered,release=Event(),Event();calls=[]
            def gate(*a,**k):
                calls.append(1)
                if len(calls)==1:entered.set();assert release.wait(30)
                return entry(*a,**k)
            with patch.object(regions,'evaluate',gate):
                pending=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'selected_value'},wait=False)
                assert entered.wait(30)
                try:
                    assert 'Cell_admitted_value' in instruction_text(client,18)
                    if conflict:
                        contract=copy.deepcopy(f['gate_contract']);contract['results']=[r for r in contract['results'] if r['location']['register']!='A0']
                        for effect in contract['effects']['registers']['locations']:
                            if effect['location']['register']=='A0':effect['effect']='clobbered'
                        foreground=replace_call_effect(client,f,disk,contract)
                    else:foreground=normal_edit(client,'comment.edit',{'text':'Concurrent selected entry comment.'})
                    assert not release.is_set()
                finally:release.set()
                if conflict:
                    result=client.call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10)['job']
                    assert result['outcome']=='conflict' and result['discarded_work']==1 and result['retried_work']==0
                    assert 'Cell_admitted_value' not in instruction_text(client,18)
                    assert 'Cell_selected_value' not in instruction_text(client,12)
                else:
                    saved=client.complete(pending)
                    assert saved['job']['discarded_work']==0 and saved['job']['retried_work']==0
                    with fresh_server() as (origin,_):
                        reopened=MemberSession(origin,f)
                        assert 'Cell_selected_value' in instruction_text(reopened,18)
                        assert 'Concurrent selected entry comment.' in instruction_text(reopened,0)
                        undo(reopened,saved['action'])
            undo(client,foreground['action']);assert client.ready()['revision']==base
        undo(client,admitted['action'])


@pytest.mark.parametrize('disk,code', [(False,0),(True,0),(False,64),(True,64)])
def test_selected_context_no_whole_policy_family_materialization(tmp_path,call_routine,disk,code):
    """Keep the stronger acceptance red, distinct from selected-source success."""
    from unittest.mock import patch
    from amiga_reversing.tools.definition_components import CurrentDefinitions
    from tests.restore_workflow.cases import OperationRefusal
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        read=CurrentDefinitions._borrow_value
        def selected_only(current,name,*a,**k):
            if name in {'policy/custom_structs','policy/entry_register_seeds','policy/seeded_code_entrypoints','policy/function_summaries'}:
                raise AssertionError('whole policy family materialized: '+name)
            return read(current,name,*a,**k)
        # Prepare actual normal evidence first: this red must be the write
        # request, not the preceding browse used by normal_edit().
        row=client.call('inspect',source_offset=0)
        with patch.object(CurrentDefinitions,'_borrow_value',selected_only):
            try:
                pending=client.call('interpret',expected_revision=row['revision'],command_id='target.custom_struct_field.rename',
                    context=row.get('target_context',{'kind':'target'}),parameters={'struct_name':'Cell','offset':4,'name':'selected_value'},
                    evidence={'reason':'Selected policy read-set contract.','evidence_refs':[row['locator']['row_key']]})
                client.complete(pending)
            except OperationRefusal as error:
                if 'whole policy family materialized:' not in str(error):raise
                pytest.xfail(str(error))
        assert 'Cell_selected_value' in instruction_text(client,18)


@pytest.mark.parametrize('legacy_schema',[routines.LEGACY_REGION_SCHEMA,routines.PREVIOUS_REGION_SCHEMA])
def test_legacy_region_certificate_requires_fresh_normal_adoption(tmp_path,call_routine,legacy_schema):
    from amiga_reversing.tools import definition_region_storage as regions,source_symbol_program as symbols
    from tests.restore_workflow.cases import undo
    with normal_active_call(tmp_path,call_routine.document()['policy'],False) as (client,f,_):
        admitted=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,False);document=current.document();named=symbols.resolved(document)
        view=copy.deepcopy(named[routines.GROUP][0]);view['schema']=legacy_schema
        producer=regions._units(named,view['request']['start'],view['producer_end'])
        boundary=records.AcceptedCallBoundary.document(named,producer,(view['start'],view['end']),
            definition=view.get('entry_definition') if legacy_schema==routines.PREVIOUS_REGION_SCHEMA else None)
        view['subject_sha256']=regions._context_subject(named,boundary,semantic=legacy_schema==routines.PREVIOUS_REGION_SCHEMA)
        expressions=[r for r in named['source_globals']['expressions'] if r.get('kind')==1 and view['start']<=r.get('source_offset',-1)<view['end']]
        view['output_sha256']=regions._context_output(named,view,regions._units(named,view['start'],view['end']),expressions)
        legacy=dc.seal({**document,routines.GROUP:[view]})
        imported=current.store.import_current(legacy,current.original,expected_parent=current.revision)
        assert imported.value(routines.GROUP)[0]['schema']==legacy_schema
        assert 'Cell_admitted_value' in instruction_text(client,18)
        changed=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'readopted_value'})
        fresh=normal_owner(f,False)
        assert fresh.value(routines.GROUP)[0]['schema']==routines.REGION_SCHEMA
        assert fresh.value(routines.GROUP)[0]['subject_sha256']!=view['subject_sha256']
        assert changed['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is True
        clean_context_agreement(f,False)
        undo(client,changed['action']);assert client.ready()['revision']==imported.revision
        assert 'Cell_admitted_value' in instruction_text(client,18)


def test_missing_accepted_entry_never_reuses_old_nominal_permission(tmp_path,call_routine):
    from amiga_reversing.tools import definition_components as cc
    from tests.restore_workflow.cases import OperationRefusal
    with normal_active_call(tmp_path,call_routine.document()['policy'],False) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,False)
        # Directly mutate the primary import through the existing publisher,
        # leaving the old boundary objects to exercise their absence guard.
        missing=cc.ScopedComponentUpdate(current,{}, {routines.GROUP:current.manifest['groups'][routines.GROUP]},removed={routines.GROUP}).commit()
        with pytest.raises(OperationRefusal) as refusal:
            normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'after_absence'})
        assert 'accepted entry import is absent' in refusal.value.payload['bounded_preflight_refusal']
        assert client.ready()['revision']==missing.revision
        assert 'Cell_after_absence' not in instruction_text(client,18)
        # No complete owned ordinary entry is supplied by deleting a context.
        # The broad producer also refuses rather than inventing that ownership.
        assert 'owned output missing native capture contribution' in str(refusal.value)


def test_accepted_entry_at_zero_replaces_its_sparse_expression(tmp_path,call_routine):
    """Zero is a source coordinate, not absent ownership or an empty body."""
    from amiga_reversing.tools import definition_region_storage as regions
    policy=copy.deepcopy(call_routine.document()['policy'])
    for row in policy['entry_register_seeds']:
        row['entry_offset']=6 if row['register']=='A3' else 0
    text=' SECTION code,code\n ORG 0\nconsumer: move.w 4(a0),d0\n rts\nentry: movea.l 0(a3),a0\n bsr.w consumer\n rts\n'
    raw,_=dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=dc.ROOT)
    original=tmp_path/'zero-entry.bin';original.write_bytes(raw)
    document,artifact,_=dc.migrate(original,policy,member='zero-entry',source_revision='public',
        load_address=0,entry_address=6,capture_source_definitions=True)
    artifact.close()
    document[routines.GROUP]=[{'schema':routines.REGION_SCHEMA,'start':0,'end':6,
        'request':{'start':6,'site':10},'dependencies':regions.binding(document)}]
    projected=regions.project_contexts(document,raw)
    expressions=[r for r in projected['source_globals']['expressions']
        if r['kind']==1 and r.get('source_offset',0)==0]
    assert len(expressions)==1 and expressions[0]['expression']=='Cell_value'
    routines.validate_call_contexts(projected)
