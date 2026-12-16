"""Mixed native source universe and paired authenticated read-set contract.

No fast rename or candidate certificate is manufactured here. Native capture and
normal saves remain the only producers; this fixture includes a real non-code
pointer expression plus nominal source declarations as well as instructions.
"""
import copy
import os
from contextlib import contextmanager

import pytest

from tests.restore_workflow.fixture import ROOT, project_fixture, real_server, fresh_server, nominal_pair_metadata
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate, undo, source, clean_reopen_agreement
from tests.restore_workflow.scope import measured, set_phase
from amiga_reversing.disasm import restoration_current as normal
from amiga_reversing.tools import definition_checkpoint as dc, source_definition_records as sr
from amiga_reversing.tools.source_identifier_records import validate_document

ASM=' SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n lea values(pc),a1\n rts\nvalues: dc.w 1\nptr: dc.l values\n'


@contextmanager
def mixed_owner(tmp_path, extra=0):
    path=tmp_path/'mixed.s'
    path.write_text(ASM+''.join(' moveq #0,d3\n rts\n' for _ in range(extra)))
    fields=nominal_pair_metadata()
    fields['seeded_entities']=[dict(type='data',hunk=0,addr=a,end=b,unit=u,subtype=s,name=n,
        seed_origin='manual_analysis',review_status='seeded',citation='Exact public data extent.')
        for a,b,u,s,n in [(10,12,'word','raw','Values'),(12,16,'pointer','pointer_table','PointerCells')]]
    fields['seeded_code_entrypoints']=[dict(hunk=0,addr=16+4*n,name='extra_'+str(n),
        seed_origin='manual_analysis',review_status='seeded',citation='Independent public routine.') for n in range(extra)]
    with project_fixture(source_path=path,metadata_fields=fields) as f, real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        current=normal.open_current(f['root'],project_root=ROOT)
        document=current.document();text=source(c)
        assert 'Pair_second(a0)' in text and 'Pair_second RS.W 1' in text
        assert 'Values(pc)' in text and 'dc.l Values' in text
        expressions=document['source_globals']['expressions']
        assert any(e['kind']==4 and e['source_offset']==12 and e['target_offset']==10 for e in expressions)
        assert any(d['name']=='Pair_second' for d in document['source_globals']['declarations'])
        yield c,f,current,document,base,text


@pytest.fixture(scope='module')
def selected_read_matrix():
    return {}


@pytest.fixture(scope='module')
def foreground_read_matrix():
    return {}


def selected_read_footprint(shapes,work):
    from collections import Counter
    # Full observed authentication, not only selected shape classes. Omission
    # of an observed dependency cannot make the paired work assertion green.
    measured_bytes=sum(r['size']*(r['initial_calls']+r['recheck_calls']) for r in shapes)
    assert measured_bytes==work['object_hash_bytes'], 'authenticated read-set omission'
    footprint=Counter()
    for row in shapes:
        shape=row['shape']
        if shape.startswith('index/run/'):shape='index/run'
        footprint[(shape,row['size'],row['initial_calls'],row['recheck_calls'])]+=1
    return sorted(footprint.items())


@pytest.mark.parametrize('extra',[0,64])
def test_mixed_producer_rename_has_bounded_total_work(tmp_path,extra,record_property,selected_read_matrix,foreground_read_matrix):
    """Normal mixed rename with exact paired fixed-touch save authentication."""
    with mixed_owner(tmp_path,extra) as (c,f,current,document,base,before):
        from amiga_reversing.tools import source_symbol_program as symbols
        admission={};canonical=symbols.capture(document,profile=admission)
        source_parts=('source_globals','source_selections','source_presentation')
        admission.update(named_source_definition_bytes=len(dc.canonical({k:document[k] for k in source_parts})),
            canonical_source_definition_bytes=len(dc.canonical({k:canonical[k] for k in source_parts})))
        from amiga_reversing.tools import definition_components as cc
        current=cc.import_current(current.store,canonical,current.original,expected_parent=base)
        base=current.revision
        assert source(c)==before
        assert 'Values(pc)' in c.call('inspect',source_offset=4)['instructions']['items'][0]['text']
        set_phase('mixed_rename')
        forbidden={d['sha256'] for d in current.manifest['groups']['source_selections']['chunks'].values() if d['start']>=16}
        symbols_group=current.manifest['groups']['source_globals/symbol_program']
        forbidden.update(d['sha256'] for key,d in symbols_group['chunks'].items()
            if key.startswith('s:') and current._chunk('source_globals/symbol_program',d)[0]['offset']>=16
            and current._chunk('source_globals/symbol_program',d)[0]['origin']==1)
        from unittest.mock import patch
        from amiga_reversing.tools import definition_project_index as index_module
        opened=[];emitted=[];read_node=index_module._node;put_node=index_module._put
        def observe_node(*args,**kwargs):
            row=read_node(*args,**kwargs);opened.append(row)
            return row
        def observe_put(*args,**kwargs):
            result=put_node(*args,**kwargs);emitted.append((args[1],result['sha256']));return result
        import time
        client_begin=time.perf_counter();request_begin=len(c.requests)
        with patch.object(index_module,'_node',observe_node),patch.object(index_module,'_put',observe_put):
            with measured(read_sets=True) as work:
                changed=mutate(c,'label.rename',{'name':'RenamedValues'},offset=10,row_kind='label')
        record_property('normal_client_timing',{'workflow_seconds':time.perf_counter()-client_begin,
            'requests':[{k:r[k] for k in ('operation','seconds','durable_seconds','route_timing') if k in r} for r in c.requests[request_begin:]]})
        record_property('rename_index_trace',{'leaf_keys':sorted({r[1] for r in opened if r[0]=='leaf'}),
            'node_reads':len(opened),'node_puts':len(emitted),'distinct_puts':len({identity for _,identity in emitted}),
            'page_puts':sum('page' in value for value,_ in emitted)})
        assert work['__coverage__']['authenticated_object_read_sets'] is True
        assert any(row.get('phase_entries') for key,row in work.items() if key.endswith(':semantic_job'))
        observed={r['sha256'] for key,row in work.items() if key!='__coverage__' for r in row.get('object_read_set',{}).values()}
        # Inspect only the already-captured authenticated read set, outside
        # timed/observed work. No extra analysis/export is commissioned here.
        import json
        phase_shapes={}
        for phase,row in work.items():
            if 'object_read_set' not in row:continue
            shapes=phase_shapes.setdefault(phase,[])
            for record in row.get('object_read_set',{}).values():
                path=current.store.root/'objects'/(record['sha256']+'.json')
                value=json.loads(path.read_bytes())
                if isinstance(value,dict) and set(value) in ({'page'},{'children'}):shape='index/page'
                elif isinstance(value,dict) and set(value)=={'run','next'}:shape='index/run/'+str(len(value['run']))
                elif isinstance(value,dict) and set(value)=={'key','value'}:shape='index/leaf/'+value['key']
                elif isinstance(value,dict) and 'path' in value:shape='group/'+('/'.join(value['path']))
                else:shape='payload/'+str(type(value).__name__)
                shapes.append({**{k:v for k,v in record.items() if k not in ('category',)},'shape':shape,'category':record['category']})
        # Attribute consumed payloads from the same already-read header/leaf
        # records, without another discovery or render.
        values={r['sha256']:json.loads((current.store.root/'objects'/(r['sha256']+'.json')).read_bytes())
                for rows in phase_shapes.values() for r in rows}
        roles={}
        def assign(identity,role):
            if identity not in values:return
            roles.setdefault(identity,set()).add(role)
        for identity,value in values.items():
            if not isinstance(value,dict):continue
            group=(value.get('value') or {}).get('group_record') if isinstance(value.get('value'),dict) else None
            if not isinstance(group,dict):continue
            role='/'.join(group.get('path',[]))
            if 'object' in group:assign(group['object']['sha256'],role)
            if isinstance(group.get('order'),dict):assign(group['order']['object']['sha256'],'order/'+role)
        for phase,rows in phase_shapes.items():
            for row in rows:
                row['roles']=sorted(roles.get(row['sha256'],()))
                value=values[row['sha256']]
                if isinstance(value,list) and value:
                    first=value[0]
                    row['payload_element']=(sorted(first) if isinstance(first,dict) else type(first).__name__)
        shapes=phase_shapes['mixed_rename:semantic_job']
        record_property('authenticated_read_shapes',shapes)
        record_property('foreground_read_shapes',{p:r for p,r in phase_shapes.items() if p.endswith((':inspect',':interpret'))})
        record_property('foreground_stage_work',{p:{k:v for k,v in r.items() if isinstance(v,(int,float))} for p,r in work.items() if p.endswith((':inspect',':interpret',':semantic_job'))})
        job_work=work['mixed_rename:semantic_job']
        footprint=selected_read_footprint(shapes,job_work)
        with pytest.raises(AssertionError,match='read-set omission'):
            selected_read_footprint(shapes[1:],job_work)
        selected_read_matrix[extra]=footprint
        if set(selected_read_matrix)=={0,64}:
            assert selected_read_matrix[0]==selected_read_matrix[64], 'unrelated definitions grew the authenticated read set'
            record_property('paired_selected_read_gate',{'same_authenticated_shapes':True,'sizes':[0,64]})
        for phase in ('mixed_rename:inspect','mixed_rename:interpret'):
            foreground_read_matrix[(phase,extra)]=selected_read_footprint(phase_shapes[phase],work[phase])
            if (phase,0) in foreground_read_matrix and (phase,64) in foreground_read_matrix:
                assert foreground_read_matrix[(phase,0)]==foreground_read_matrix[(phase,64)], 'unrelated definitions grew foreground '+phase
        assert not (observed&forbidden),'ordinary rename read unrelated source payload'
        unrelated_policy=current.manifest['groups'].get('policy/seeded_code_entrypoints')
        if unrelated_policy and unrelated_policy['kind']=='paged-list':
            assert not observed & {d['sha256'] for d in unrelated_policy['chunks'].values()}, 'rename loaded unrelated policy payload'
        ordinary=changed['job']['reconciliation']['ordinary_work']
        assert ordinary['top_level_policy_rows_materialized']==3
        assert 'policy/seeded_code_entrypoints' not in ordinary['policy_keys_certified']
        assert not sum(row.get('document_calls',0) for key,row in work.items() if key!='__coverage__')
        if forbidden:
            # A real extra authenticated read must trip this same witness.
            descriptor=next(d for d in current.manifest['groups']['source_selections']['chunks'].values() if d['sha256'] in forbidden)
            from amiga_reversing.tools import definition_components as cc
            probe=cc.CurrentDefinitions.open(current.store,current.original,revision=current.revision)
            with measured(read_sets=True) as injected:probe._chunk('source_selections',descriptor)
            injected_hashes={r['sha256'] for key,row in injected.items() if key!='__coverage__' for r in row.get('object_read_set',{}).values()}
            assert injected_hashes&forbidden,'unrelated-source read observer did not detect the control'

        after=source(c)
        assert 'RenamedValues(pc)' in after and 'dc.l RenamedValues' in after
        assert 'Pair_second RS.W 1' in after and 'Pair_second(a0)' in after
        clean_reopen_agreement(c)
        with fresh_server() as (origin,counts):
            fresh=Session(origin,f)
            assert source(fresh)==after
        assert not any(counts.values())
        if extra==0 and os.environ.get('RESTORE_MIXED_RENAME_FINAL_VERIFY')=='1':
            proof=c.call('verify',expected_revision=changed['revision'])
            assert proof['exact'] and proof['framework_exact']
            record_property('independent_changed_byte_proof',{k:proof[k] for k in ('exact','framework_exact','receipt_id')})
        undo(c,changed['action']);assert c.ready()['revision']==base and source(c)==before
        record_property('mixed_rename_work',{'unrelated_code':extra,
            'one_time_canonical_admission':admission,
            'unrelated_source_payload_reads':len(observed&forbidden),'read_set_observer_active':True,
            'ordinary_work':changed['job']['reconciliation']['ordinary_work'],
            'actual_work':{p:{k:v for k,v in row.items() if isinstance(v,(int,float))} for p,row in work.items() if p!='__coverage__'},
            'source_records':{'expressions':len(document['source_globals']['expressions']),
                'declarations':len(document['source_globals']['declarations']),
                'selections':len(document['source_selections'])},
            'contribution_coverage':document['source_globals']['identifier_contract']})
        assert not changed['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'], \
            'Complete mixed-producer rename still materializes the whole owner; bound is not qualified'
        assert not changed['job']['reconciliation']['ordinary_work'].get('whole_policy_materialized'), \
            'Canonical rename still materializes the whole policy; total-work bound remains unqualified'


def test_omitted_data_producer_is_invisible_to_base_contributions_but_not_source_oracle(tmp_path,record_property):
    """Negative control: hashing only the new base records is not completeness."""
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        omitted=copy.deepcopy(document)
        omitted['source_globals']['expressions']=[e for e in omitted['source_globals']['expressions']
            if not(e['kind']==4 and e.get('source_offset',0)==12)]
        assert len(omitted['source_globals']['expressions'])==len(document['source_globals']['expressions'])-1
        assert omitted['source_selections']==document['source_selections']
        assert omitted['source_globals']['labels']==document['source_globals']['labels']
        assert omitted['source_globals']['declarations']==document['source_globals']['declarations']
        # The partial classifier deliberately cannot certify this producer. Do
        # not pretend its success authenticates the complete effective program.
        validate_document(omitted,current.raw)
        omitted['source_definition_admission_sha256']=dc.sha(dc.canonical({k:omitted[k]
            for k in ('source_globals','source_selections','source_presentation')}))
        omitted=dc.seal(omitted)
        artifact=sr.open_source_artifact(omitted,current.original)
        try:missed=artifact.inline_source_text_with_profile()[0]
        finally:artifact.close()
        assert 'dc.l Values' not in missed and 'dc.l Values' in before
        assert missed!=before  # A missing consumer fails the exact source oracle.
        assert c.ready()['revision']==base and source(c)==before  # Never publish it.
        record_property('omitted_producer_control',{'partial_base_validation_passed':True,
            'base_records_identical':True,'full_source_oracle_rejected_omission':True,
            'omitted_source_site':12,'native_expression_kind':4,'persisted':False})


@pytest.mark.parametrize('collision',[False,True])
def test_mixed_universe_safe_fallback_composes_or_refuses_namespace_race(tmp_path,collision):
    import threading
    from unittest.mock import patch
    from tests.restore_workflow.cases import OperationRefusal
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        row=c.call('inspect',source_offset=10,row_kind='label')
        entered,released=threading.Event(),threading.Event()
        native=dc.reconcile_artifact
        def gate(*a,**kw):
            if not entered.is_set():
                entered.set();assert released.wait(30),'mixed rename watchdog'
            return native(*a,**kw)
        with patch.object(dc,'reconcile_artifact',gate):
            pending=c.call('interpret',expected_revision=base,command_id='label.rename',
                context=row['commands']['context'],parameters={'name':'Destination'},
                evidence={'reason':'Exact public instruction and data consumers.',
                          'evidence_refs':[row['locator']['row_key']]})
            assert pending['saved'] is False and pending['current_evidence'] is False
            assert pending['evidence_scope']=='pending_proposal'
            assert entered.wait(15)
            try:
                assert 'dc.l Values' in source(c)  # Foreground browse while gated.
                foreground=(mutate(c,'target.equate.add',{'name':'Destination','value':17}) if collision else
                    mutate(c,'comment.edit',{'text':'Independent mixed-owner note.'},offset=8))
            finally:released.set()
            if collision:
                with pytest.raises(OperationRefusal,match='conflict|collision|duplicate|changed'):
                    c.complete(pending)
                assert c.ready()['revision']==foreground['revision']
                assert 'Destination(pc)' not in source(c) and 'dc.l Values' in source(c)
            else:
                renamed=c.complete(pending)
                assert 'Destination(pc)' in source(c) and 'dc.l Destination' in source(c)
                assert 'Independent mixed-owner note.' in source(c)
                clean_reopen_agreement(c)
                undo(c,renamed['action'])
                assert 'Independent mixed-owner note.' in source(c) and 'dc.l Values' in source(c)
        clean_reopen_agreement(c)
        undo(c,foreground['action']);assert c.ready()['revision']==base and source(c)==before


def test_canonical_native_symbol_program_emits_mixed_owner(tmp_path,record_property):
    """The representation/emitter cut, not permission for a bounded rename."""
    from amiga_reversing.tools import source_symbol_program as symbols
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        profile={};canonical=symbols.capture(document,profile=profile)
        table=canonical['source_globals']['symbol_program']
        assert table['namespace']=='source-global' and table['owner']=='self'
        assert {r['name'] for r in table['symbols']} >= {'Values','Pair_second','Pair_SIZEOF','PointerCells'}
        assert any(u['kind']==1 and u['row']==0 for u in table['uses'])
        assert any(u['kind']==4 for u in table['uses'])
        assert any(u['kind']==2 for u in table['uses'])
        assert all(not e.get('expression') and not e.get('target_symbol') and not e.get('base_symbol')
                   for e in canonical['source_globals']['expressions'])
        assert all(not r.get('name') for r in canonical['source_globals']['declarations'])
        for row in canonical['source_selections']:
            assert 'identifier_contribution' not in row
            if row['kind']=='instruction':
                ins=row['instruction_definition']
                assert all(not d['symbol_ref'].get('name') for k in ('encoding_operands','display_operands') for d in ins[k])
                assert all(not a.get('symbol_name') for a in ins['symbol_accesses'])
        baseline=sr.open_source_artifact(document,current.original)
        try:expected=baseline.inline_source_text_with_profile()[0]
        finally:baseline.close()
        artifact=sr.open_source_artifact(canonical,current.original)
        try:assert artifact.inline_source_text_with_profile()[0]==expected
        finally:artifact.close()
        record_property('canonical_native_capture',profile)
        # Meter actual minimum array reservations, including zero live rows.
        import ctypes as C,json
        dll=dc.cb._platform_file_dll(ROOT);generation=sr.ProgramGeneration()
        sr.require_body_abi(dll)
        function=dll.m68k_render_source_generation_create_v2
        function.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.c_uint32,C.POINTER(sr.ProgramGeneration)]
        function.restype=C.c_int
        with generation.owned(dll):
            assert function(C.byref(sr.Globals()),None,0,15,C.byref(generation))==0
            measured_empty=json.loads(generation.encoded(dll))['work']
            expected_empty=sum(C.sizeof(t) for t in (symbols.Symbol,symbols.Use,sr.Expression,sr.Declaration,sr.Label,sr.Instruction))
            assert measured_empty['owned_array_requested_bytes']==expected_empty
            record_property('canonical_empty_array_reservation',measured_empty)




def test_canonical_symbols_save_reopen_and_exact_inverse(tmp_path,record_property):
    from amiga_reversing.tools import source_symbol_program as symbols,definition_components as cc
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        # Independent, ordinary native reconciliation supplies the source oracle.
        physical=mutate(c,'label.rename',{'name':'ValueRecord'},offset=10,row_kind='label')
        nominal=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'amount'})
        clean_reopen_agreement(c)
        reference=normal.open_current(f['root'],project_root=ROOT)
        artifact=sr.open_source_artifact(reference,reference.original)
        try:expected_native=artifact.inline_source_text_with_profile()[0]
        finally:artifact.close()
        undo(c,nominal['action']);undo(c,physical['action'])
        assert c.ready()['revision']==base
        profile={};canonical=symbols.capture(document,profile=profile)
        admitted=cc.import_current(current.store,canonical,current.original,expected_parent=base)
        assert source(c)==before
        changed=admitted.document()
        for symbol in changed['source_globals']['symbol_program']['symbols']:
            if symbol['name']=='Values':symbol['name']='ValueRecord'
            if symbol['name']=='Pair_second':symbol['name']='Pair_amount'
        changed=symbols._seal(changed)
        import time
        set_phase('canonical_component')
        started=time.perf_counter()
        with measured() as work:
            saved=admitted.prepare_update(changed).commit()
        save_seconds=time.perf_counter()-started
        assert saved.revision!=admitted.revision
        assert saved.value('source_selections')==admitted.value('source_selections')
        assert saved.value('source_globals/expressions')==admitted.value('source_globals/expressions')
        assert saved.value('source_globals/declarations')==admitted.value('source_globals/declarations')
        artifact=sr.open_source_artifact(saved,saved.original)
        try:assert artifact.inline_source_text_with_profile()[0]==expected_native
        finally:artifact.close()
        exact=source(c)
        assert 'ValueRecord(pc)' in exact and 'dc.l ValueRecord' in exact
        assert 'Pair_amount(a0)' in exact and 'Pair_amount RS.W 1' in exact
        with fresh_server() as (origin,counts):assert source(Session(origin,f))==exact
        assert not any(counts.values())
        if os.environ.get('RESTORE_CANONICAL_SYMBOL_FINAL_VERIFY')=='1':
            proof=c.call('verify',expected_revision=saved.revision)
            assert proof['exact'] and proof['framework_exact']
            record_property('canonical_independent_byte_proof',{k:proof[k] for k in ('exact','framework_exact','receipt_id')})
        with pytest.raises(ValueError,match='changed|conflict|stale'):
            admitted.prepare_update(changed).commit()
        restored=cc.ScopedComponentUpdate.restore(saved,admitted,saved.manifest['groups']).commit()
        assert restored.revision==admitted.revision and source(c)==before
        # Same publisher: a genuinely independent authored comment can advance
        # HEAD while the prepared source change remains valid.
        pending=restored.prepare_update(changed,ignore_groups={'policy/entry_comments'})
        noted=restored.add_comment(offset=8,text='Independent canonical note.',expected_revision=restored.revision)
        composed=pending.commit()
        assert 'Independent canonical note.' in source(c) and 'Pair_amount(a0)' in source(c)
        retained=cc.ScopedComponentUpdate.restore(composed,noted,composed.manifest['groups']).commit()
        assert retained.revision==noted.revision and 'Independent canonical note.' in source(c)
        cleared=retained.remove_comment(offset=8,expected_revision=retained.revision)
        assert cleared.revision==admitted.revision and source(c)==before
        record_property('canonical_component_save',{'native_capture':profile,'source_spelling_definitions_changed':2,
            'consumer_records_unchanged':True,'native_clean_source_exact':True,'fresh_reopen':True,
            'exact_inverse':True,'independent_comment_composed':True,'saved_commit_profile':saved.commit_profile,'component_save_seconds':save_seconds,
            'work':{p:{k:v for k,v in row.items() if isinstance(v,(int,float))} for p,row in work.items() if p!='__coverage__'},
            'canonical_source_bytes':len(dc.canonical(canonical)), 'named_source_bytes':len(dc.canonical(document)),
            'limits':'Explicit component admission/save only. Normal interactive canonical queries and semantic writers remain unqualified; full source validation is not bounded.'})


def test_canonical_symbol_program_refuses_omission_collision_and_unsupported_producers(tmp_path):
    from amiga_reversing.tools import source_symbol_program as symbols,definition_components as cc
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        expected_references=c.call('query',kind='references',symbol='Values')['items']
        assert {r['source_offset'] for r in expected_references}=={4,12}
        assert all(r['target_offset']==10 for r in expected_references)
        canonical=symbols.capture(document)
        admitted=cc.import_current(current.store,canonical,current.original,expected_parent=base)
        for damage in ('missing_use','duplicate_use','foreign_owner','foreign_namespace','collision','stale_physical_origin','stale_nominal_origin','copied_spelling','wrong_operand_kind','changed_policy'):
            candidate=admitted.document();program=candidate['source_globals']['symbol_program']
            if damage=='missing_use':
                program['uses']=[u for u in program['uses'] if not(u['kind']==1 and u['row']==0 and u['field']==0)]
            elif damage=='duplicate_use':program['uses'].append(copy.deepcopy(program['uses'][0]))
            elif damage=='foreign_owner':program['owner']='overlay'
            elif damage=='foreign_namespace':program['namespace']='external'
            elif damage=='collision':program['symbols'][0]['name']=program['symbols'][1]['name']
            elif damage=='stale_physical_origin':next(s for s in program['symbols'] if s['name']=='Values')['offset']+=2
            elif damage=='stale_nominal_origin':next(s for s in program['symbols'] if s['name']=='Pair_second')['offset']+=2
            elif damage=='changed_policy':
                candidate['policy']['custom_structs'][0]['fields'][0]['offset']=0
                candidate['admission_policy_sha256']=dc.sha(dc.canonical(candidate['policy']))
            elif damage=='wrong_operand_kind':candidate['source_selections'][0]['instruction_definition']['encoding_operands'][0]['operand_kind']+=1
            else:candidate['source_globals']['expressions'][0]['expression']='Values'
            with pytest.raises(ValueError,match='canonical|symbol|namespace'):
                admitted.prepare_update(symbols._seal(candidate)).commit()
            assert admitted.store.resolve_head()==admitted.revision
        for damage in ('alias','compound_expression','external_reference','unowned_layout','string_body'):
            unsupported=copy.deepcopy(document)
            if damage=='alias':unsupported['source_globals']['runtime_aliases']=[{'name':'OtherAlias','source_offset':10,'runtime_address':4106}]
            elif damage=='compound_expression':unsupported['source_globals']['expressions'][0]['expression']='Values+$0'
            elif damage=='external_reference':unsupported['source_selections'][0]['instruction_definition']['display_operands'][0]['symbol_ref']['name']='UnprovedExternal'
            elif damage=='string_body':next(u for u in unsupported['source_selections'] if u['kind']=='structured_data')['kind']='string'
            else:
                for d in unsupported['source_globals']['declarations']:
                    d.pop('nominal_type_plus_one',None);d.pop('nominal_field_plus_one',None)
            with pytest.raises(ValueError,match='unsupported|unrecognized'):
                symbols.capture(unsupported)
        # The shared native-resolved reader must retain both instruction and
        # non-instruction pointer references, never an empty unresolved set.
        assert 'Values(pc)' in c.call('inspect',source_offset=4)['instructions']['items'][0]['text']
        assert c.call('query',kind='references',symbol='Values')['items']==expected_references
        assert source(c)==before


@pytest.mark.parametrize('collision',[False,True])
def test_normal_canonical_rename_composes_comment_or_detects_namespace_conflict(tmp_path,collision):
    import threading
    from unittest.mock import patch
    from amiga_reversing.tools import source_symbol_program as symbols,definition_components as cc
    from tests.restore_workflow.cases import OperationRefusal
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        base=current.revision;entered,released=threading.Event(),threading.Event();commit=cc.ScopedComponentUpdate.commit
        destination='Destination'
        def gate(update):
            if symbols.GROUP in update.changes and not entered.is_set():
                entered.set();assert released.wait(30),'canonical save gate watchdog'
            return commit(update)
        with patch.object(cc.ScopedComponentUpdate,'commit',gate):
            pending=mutate(c,'label.rename',{'name':destination},offset=10,row_kind='label',wait_ready=False)
            assert pending['saved'] is False and pending['current_evidence'] is False
            assert pending['evidence_scope']=='pending_proposal'
            assert entered.wait(15)
            try:
                assert 'Values(pc)' in c.call('inspect',source_offset=4)['instructions']['items'][0]['text']
                foreground=(mutate(c,'label.rename',{'name':destination},offset=12,row_kind='label') if collision else
                    mutate(c,'comment.edit',{'text':'Normal canonical foreground note.'},offset=8))
            finally:released.set()
            if collision:
                with pytest.raises(OperationRefusal,match='conflict|changed'):
                    c.complete(pending)
                assert c.ready()['revision']==foreground['revision']
                assert 'dc.l Values' in source(c) and 'Destination:' in source(c)
            else:
                changed=c.complete(pending)
                assert changed['semantic_analysis_runs']==0
                assert 'Destination(pc)' in c.call('inspect',source_offset=4)['instructions']['items'][0]['text']
                assert 'dc.l Destination' in source(c) and 'Normal canonical foreground note.' in source(c)
                clean_reopen_agreement(c)
                undo(c,changed['action']);assert 'Normal canonical foreground note.' in source(c)
        clean_reopen_agreement(c)
        undo(c,foreground['action']);assert c.ready()['revision']==base and source(c)==before


def test_normal_canonical_read_refuses_corrupt_use_and_changed_original(tmp_path):
    from amiga_reversing.tools import source_symbol_program as symbols,definition_components as cc
    from tests.restore_workflow.cases import OperationRefusal
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        assert 'Values(pc)' in c.call('inspect',source_offset=4)['instructions']['items'][0]['text']
        descriptor=current.manifest['groups'][symbols.GROUP]['chunks']['u:00000004:00000001']
        path=current.store.root/'objects'/(descriptor['sha256']+'.json')
        payload=path.read_bytes();mode=path.stat().st_mode&0o777
        try:
            path.chmod(0o600);path.write_bytes(b'X'+payload[1:])
            with pytest.raises(OperationRefusal,match='identity|component|authentication'):
                c.call('inspect',source_offset=4)
        finally:path.write_bytes(payload);path.chmod(mode)
        original=f['original'].read_bytes()
        try:
            f['original'].write_bytes(bytes([original[0]^1])+original[1:])
            with pytest.raises(OperationRefusal,match='input|original|identity'):
                c.call('inspect',source_offset=4)
        finally:f['original'].write_bytes(original)
        assert source(c)==before


def test_certified_policy_omission_changes_real_collision_result(tmp_path, monkeypatch):
    """Dropping an input would accept an authored collision, not just read less."""
    from amiga_reversing.tools import source_symbol_program as symbols, definition_components as cc
    from amiga_reversing.disasm.effective_metadata import reduce_definition_label_intent
    from tests.restore_workflow.cases import OperationRefusal
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        # An authored namespace constraint is input to the reducer even when
        # that spelling is not a winning native source definition.
        document['policy']['seeded_code_labels']=[dict(hunk=0,addr=0,name='fixture_entry',
            seed_origin='manual_analysis',review_status='seeded',citation='Public namespace constraint.')]
        document['admission_policy_sha256']=dc.sha(dc.canonical(document['policy']))
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        base=current.revision
        assert current.manifest['groups'][symbols.GROUP]['chunks'].get('n:fixture_entry') is None
        before=source(c)
        inputs=symbols.policy_inputs(current)
        legacy=current.document();program=legacy['source_globals']['symbol_program']
        program['schema']=symbols.LEGACY_SCHEMA;program.pop('policy_binding')
        program['policy_sha256']=dc.sha(dc.canonical({k:v for k,v in legacy['policy'].items() if k!='entry_comments'}))
        symbols.require_binding(legacy)
        legacy['policy']['seeded_code_labels'][0]['name']='ChangedAfterAdmission'
        with pytest.raises(ValueError,match='producer re-admission'):
            symbols.require_binding(legacy)
        payload={'label':{'name':'fixture_entry','previous_name':'Values','addr':10,'hunk':0,'scope':'global','address_domain':'source'}}
        from amiga_reversing.disasm.binary_source import resolve_target_binary_source
        kwargs=dict(binary_source=resolve_target_binary_source(f['root'],ROOT),intent_identity='current_definition:'+base)
        # The existing complete reducer refuses the actual metadata namespace.
        with pytest.raises(ValueError,match='conflict'):
            reduce_definition_label_intent(f['root'],inputs.metadata,payload,policy_scope=inputs,**kwargs)
        # Deliberately unsafe missing input admits that same wrong declaration.
        from dataclasses import replace
        unsafe=replace(inputs.metadata,seeded_code_labels=())
        fields=reduce_definition_label_intent(f['root'],unsafe,payload,**kwargs)
        assert any(r['addr']==10 and r['name']=='fixture_entry' for r in fields['seeded_entities'])
        with pytest.raises(ValueError,match='incomplete certified'):
            reduce_definition_label_intent(f['root'],unsafe,payload,policy_scope=inputs,**kwargs)
        read=symbols.read_policy_key
        monkeypatch.setattr(symbols,'read_policy_key',lambda owner,key,group=None:
            (None,False) if key=='seeded_code_labels' else read(owner,key,group))
        with pytest.raises(OperationRefusal,match='policy dependency omitted or stale'):
            mutate(c,'label.rename',{'name':'SafeName'},offset=10,row_kind='label')
        assert c.ready()['revision']==base and source(c)==before


def test_normal_canonical_rename_refuses_uncertified_policy_bounds(tmp_path):
    from amiga_reversing.tools import source_symbol_program as symbols,definition_components as cc
    from tests.restore_workflow.cases import OperationRefusal
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        document['policy']['suppressed_seeded_items']=[dict(kind='seeded_code_entrypoint',hunk=0,addr=14)]
        document['admission_policy_sha256']=dc.sha(dc.canonical(document['policy']))
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        before=source(c)
        assert symbols.policy_inputs(current).whole
        with pytest.raises(OperationRefusal,match='wider accepted-source reconciliation required'):
            mutate(c,'label.rename',{'name':'NewName'},offset=10,row_kind='label')
        assert c.ready()['revision']==current.revision and source(c)==before


def test_normal_canonical_index_staging_interruption_preserves_old_head(tmp_path):
    from unittest.mock import patch
    from amiga_reversing.tools import source_symbol_program as symbols,definition_components as cc,definition_project_index as index_module
    from tests.restore_workflow.cases import OperationRefusal
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        base=current.revision;put=index_module._put;calls=[]
        def fail(root,value,**kwargs):
            calls.append(value)
            if len(calls)==3:raise OSError('injected batch staging interruption')
            return put(root,value,**kwargs)
        with patch.object(index_module,'_put',fail):
            with pytest.raises(OperationRefusal,match='injected batch staging interruption'):
                mutate(c,'label.rename',{'name':'InterruptedName'},offset=10,row_kind='label')
        assert len(calls)==3 and c.ready()['revision']==base
        with fresh_server() as (origin,counts):
            reopened=Session(origin,f)
            assert reopened.ready()['revision']==base and source(reopened)==before
        assert not any(counts.values())
        changed=mutate(c,'label.rename',{'name':'InterruptedName'},offset=10,row_kind='label')
        assert 'InterruptedName(pc)' in source(c)
        clean_reopen_agreement(c)
        undo(c,changed['action']);assert c.ready()['revision']==base and source(c)==before


def test_canonical_source_record_explicit_migration_keeps_old_reader(tmp_path):
    from unittest.mock import patch
    from amiga_reversing.tools import source_symbol_program as symbols,definition_components as cc
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        admitted=symbols.capture(document)
        with patch.object(symbols,'FORMAT','source-symbol-components-v1'):
            old=cc.import_current(current.store,admitted,current.original,expected_parent=base)
        assert old.manifest['groups'].index.domain is None
        old_document=old.document()
        changed=mutate(c,'label.rename',{'name':'OldFormatName'},offset=10,row_kind='label')
        assert 'OldFormatName(pc)' in source(c)
        undo(c,changed['action']);assert c.ready()['revision']==old.revision
        put=__import__('amiga_reversing.tools.definition_project_index',fromlist=['_put'])._put
        def interrupted(root,value,**kwargs):
            if isinstance(value,dict) and isinstance(value.get('value'),dict) and 'group_record' in value['value']:
                raise OSError('injected source-record migration interruption')
            return put(root,value,**kwargs)
        with patch('amiga_reversing.tools.definition_project_index._put',interrupted):
            with pytest.raises(OSError,match='source-record migration interruption'):
                cc.import_current(old.store,old_document,old.original,expected_parent=old.revision)
        assert old.store.resolve_head()==old.revision and old.document()==old_document
        migrated=cc.import_current(old.store,old_document,old.original,expected_parent=old.revision)
        assert migrated.manifest['groups'].index.domain=='source-groups'
        assert migrated.document()==old_document==old.document()
        assert source(c)==before
        with fresh_server() as (origin,counts):
            reopened=Session(origin,f);assert source(reopened)==before
            changed=mutate(reopened,'label.rename',{'name':'MigratedName'},offset=10,row_kind='label')
            assert 'MigratedName(pc)' in source(reopened)
            undo(reopened,changed['action']);assert reopened.ready()['revision']==migrated.revision
        assert not any(counts.values())


def test_point_policy_bounds_are_real_dependencies(tmp_path):
    from amiga_reversing.tools import source_symbol_program as symbols,definition_components as cc
    from amiga_reversing.tools.definition_group_index import POINT_SCHEMA
    with mixed_owner(tmp_path,64) as (c,f,current,document,base,before):
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        key='policy/seeded_code_entrypoints';group=current.manifest['groups'][key]
        assert group['point_schema']==POINT_SCHEMA and group['point_start']==16
        assert symbols.policy_rows_at(current,'seeded_code_entrypoints',10)==[]
        assert symbols.policy_rows_at(current,'seeded_code_entrypoints',16)[0]['addr']==16
        for damage in ('bound','chunk','page_size','count'):
            forged=copy.deepcopy(group)
            if damage=='bound':forged['point_start']=17
            elif damage=='page_size':forged['page_size']=0
            elif damage=='count':forged['count']+=1
            else:
                at=next(iter(forged['chunks']));forged['chunks'][at]['start']+=1
            with pytest.raises(ValueError,match='bounds|count|ordinals'):
                cc.ScopedComponentUpdate(current,{key:forged},{key:group}).commit()
            assert current.store.resolve_head()==current.revision
        from amiga_reversing.tools.definition_group_index import decode_header
        wire=copy.deepcopy(current.manifest['groups'].index[key]['group_record'])
        for damage in ('missing','version','size'):
            bad=copy.deepcopy(wire)
            if damage=='missing':bad.pop('point_end')
            elif damage=='version':bad['point_schema']='unknown'
            else:bad['chunks']['index']['size']='1'
            with pytest.raises(ValueError,match='point policy'):
                decode_header(bad)
        assert source(c)==before


def test_live_worker_rename_notification_and_durability_are_distinct(tmp_path,record_property):
    import asyncio,json,threading,time
    from unittest.mock import patch
    from tests.restore_workflow.persistent_session import connected,request,complete
    from tests.restore_workflow.run import case_metrics
    from amiga_reversing.tools import source_symbol_program as symbols,definition_components as cc
    with mixed_owner(tmp_path) as (c,f,current,document,base,before):
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        base=current.revision;calls=[];samples=[];actions=[];foreground=[]
        entered,released=threading.Event(),threading.Event();commit=cc.ScopedComponentUpdate.commit
        def gate(update):
            if symbols.GROUP in update.changes and not entered.is_set():
                entered.set();assert released.wait(30),'live notification gate watchdog'
            return commit(update)
        async def run():
            async with connected(c.origin) as (worker,startup):
                project=f['target'];revision=base
                for index in range(3):
                    row=await request(worker,calls,'restoration_inspect',{'project':project,
                        'expected_revision':revision,'source_offset':10,'row_kind':'label'})
                    start=time.perf_counter()
                    context=patch.object(cc.ScopedComponentUpdate,'commit',gate) if index==0 else __import__('contextlib').nullcontext()
                    with context:
                        pending=await request(worker,calls,'restoration_interpret',{'project':project,
                            'expected_revision':revision,'command_id':'label.rename','context':row['commands']['context'],
                            'parameters':{'name':'WorkerValues'+str(index)},'question':'Rename this proved data owner?',
                            'reason':'Exact native physical definition and consumers.','source_evidence_status':'analysis_proven',
                            'source_evidence_refs':[row['locator']['row_key']]})
                        dispatch=time.perf_counter()-start
                        assert pending['pending'] and pending['saved'] is False and pending['current_evidence'] is False
                        assert pending['evidence_scope']=='pending_proposal'
                        if index==0:
                            assert await asyncio.to_thread(entered.wait,15)
                            try:
                                visible=await request(worker,calls,'restoration_inspect',{'project':project,'expected_revision':revision,'source_offset':4})
                                assert 'Values(pc)' in visible['instructions']['items'][0]['text']
                                note_row=await request(worker,calls,'restoration_inspect',{'project':project,'expected_revision':revision,'source_offset':8})
                                note=await request(worker,calls,'restoration_interpret',{'project':project,
                                    'expected_revision':note_row['revision'],'command_id':'comment.edit',
                                    'context':note_row['commands']['context'],'parameters':{'text':'Live worker foreground note.'},
                                    'question':'Document the independent return?','reason':'Public independent instruction.',
                                    'source_evidence_status':'analysis_proven','source_evidence_refs':[note_row['locator']['row_key']]})
                                assert not note.get('pending');foreground.append(note['action'])
                                assert pending['revision']==base and note['revision']!=base
                                assert pending['current_evidence'] is False
                            finally:released.set()
                        result,job=await complete(worker,calls,project,pending)
                        durable=time.perf_counter()-start
                        assert result and job['status']=='completed' and result['current_evidence'] is False
                        revision=result['revision'];actions.append(result['action'])
                        checked=await request(worker,calls,'restoration_inspect',{'project':project,
                            'expected_revision':revision,'source_offset':4})
                        assert 'WorkerValues'+str(index)+'(pc)' in checked['instructions']['items'][0]['text']
                        samples.append({'operation':'interpret','command_id':'label.rename','phase':'case','exit_code':0,
                            'seconds':dispatch,**({'durable_seconds':durable} if index else {}),'deterministically_gated':index==0})
                return startup
        startup=asyncio.run(run())
        assert 'dc.l WorkerValues2' in source(c) and 'Live worker foreground note.' in source(c)
        clean_reopen_agreement(c)
        for action in reversed(actions):undo(c,action)
        assert 'Live worker foreground note.' in source(c) and 'Values(pc)' in source(c)
        undo(c,foreground[0]);assert c.ready()['revision']==base and source(c)==before
        contract=json.loads((ROOT/'docs/contracts/restore-workflow-v26.json').read_text())
        metrics,latency=case_metrics('rename',samples,{},correctness='pass',contract=contract)
        record_property('live_worker_notification',{'startup_seconds':startup,'samples':samples,'metrics':metrics,
            'latency_status':latency,'correctness':'pass','calls':calls,'scope':'Existing stdio MCP/client -> same normal service and atomic writer; fresh CLI gate remains separate.',
            'gated_control':'First save paused at publication; notification stays noncurrent while browse/comment proceeds. Gated durable duration deliberately not used as a latency sample.'})
        assert latency=='pass', 'live worker missed unchanged v26 rename budget'


def test_fresh_cli_rename_completion_trace(tmp_path,record_property):
    """Attribute real process/poll delay without replacing the normal client.

    Contract negotiation is protocol evidence, completion is historical, and a
    later current-source read must still authenticate. None can substitute for
    another merely because its reply happens to mention the same revision.
    """
    import time
    from unittest.mock import patch
    from amiga_reversing.disasm import server
    from amiga_reversing.tools import definition_components as cc,definition_resources as resources
    from amiga_reversing.tools import source_symbol_program as symbols
    from tests.restore_workflow.run import case_metrics
    import json
    with mixed_owner(tmp_path) as (initial,f,current,document,base,before):
        current=cc.import_current(current.store,symbols.capture(document),current.original,expected_parent=base)
        base=current.revision;routes=[];requests=[];terminal=[]
        route=server.route_request;freeze=resources.freeze
        def observe_route(method,path,query,body=None):
            began=time.perf_counter()
            try:return route(method,path,query,body)
            finally:routes.append({'start':began,'end':time.perf_counter(),
                'kind':'contract' if path=='/api/app-contract' else 'operation',
                'operation':body.get('operation') if isinstance(body,dict) else None})
        def observe_freeze(value):
            result=freeze(value)
            if isinstance(value,dict) and value.get('record_complete') and value.get('status')=='completed':
                terminal.append(time.perf_counter())
            return result
        class TracedSession(Session):
            trace_enabled=True
            def call(self,operation,**parameters):
                if not self.trace_enabled:return super().call(operation,**parameters)
                began=time.perf_counter();first=len(routes)
                result=super().call(operation,**parameters)
                ended=time.perf_counter();seen=routes[first:]
                # Real subprocess CLI: one handshake and exactly one requested
                # operation. A duplicate snapshot request makes this red.
                assert [r['kind'] for r in seen]==['contract','operation']
                assert seen[1]['operation']==operation
                requests.append({'operation':operation,'historical':parameters.get('state_scope')=='job',
                    'before_protocol_seconds':seen[0]['start']-began,
                    'contract_route_seconds':seen[0]['end']-seen[0]['start'],
                    'between_routes_seconds':seen[1]['start']-seen[0]['end'],
                    'operation_route_seconds':seen[1]['end']-seen[1]['start'],
                    'after_route_seconds':ended-seen[1]['end'],
                    'wall_seconds':ended-began})
                return result
        c=TracedSession(initial.origin,f);set_phase('fresh_cli_trace')
        with patch.object(server,'route_request',observe_route),patch.object(resources,'freeze',observe_freeze),measured() as work:
            row=c.call('inspect',source_offset=10,row_kind='label')
            started=time.perf_counter()
            pending=c.call('interpret',expected_revision=row['revision'],command_id='label.rename',
                context=row['commands']['context'],parameters={'name':'TraceValues'},
                evidence={'reason':'Exact public mixed producer rename.','evidence_refs':[row['locator']['row_key']]})
            assert pending['pending'] and pending['saved'] is False and pending['current_evidence'] is False
            changed=c.complete(pending)
            observed=time.perf_counter()
            assert len(terminal)==1 and started<=terminal[0]<=observed
            assert changed['current_evidence'] is False and changed['observation_scope']=='job'
            checked=c.call('inspect',expected_revision=changed['revision'],source_offset=4)
            assert 'TraceValues(pc)' in checked['instructions']['items'][0]['text']
        TracedSession.trace_enabled=False
        historical=work['fresh_cli_trace:state']
        assert historical['historical_job_requests']>=1 and historical['current_subject_requests']==0
        for counter in ('native_tool_auth_read_bytes','image_read_bytes','object_hash_bytes',
                        'current_snapshot_constructions','component_view_constructions'):
            assert historical.get(counter,0)==0,(counter,historical)
        assert work['fresh_cli_trace:inspect']['native_tool_auth_read_bytes']>0
        assert work['fresh_cli_trace:semantic_job']['native_tool_auth_read_bytes_under_lock']>0
        clean_reopen_agreement(c)
        undo(c,changed['action']);assert c.ready()['revision']==base and source(c)==before
        metrics,latency=case_metrics('rename',c.requests,{},correctness='pass',
            contract=json.loads((ROOT/'docs/contracts/restore-workflow-v26.json').read_text()))
        record_property('fresh_cli_trace',{'requests':requests,
            'dispatch_to_terminal_record_seconds':terminal[0]-started,
            'dispatch_to_observed_completion_seconds':observed-started,
            'terminal_record_to_observed_completion_seconds':observed-terminal[0],
            'historical_poll_work':historical,'actual_work':work,
            'existing_contract_metrics':metrics,'existing_contract_latency':latency,
            'limits':'Before protocol includes process startup/imports/argument parsing/HTTP setup, not pure CPU time. Terminal record follows durable publication. Post-completion current inspect remains separately authenticated. One trace is attribution, not a multi-sample latency qualification.'})
