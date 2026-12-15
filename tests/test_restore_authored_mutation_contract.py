"""Authored source sites, native expression producers and selective annotations.

All saves use the normal CLI/server and the one opt-in accepted primary.
The bounded-label test deliberately stays red until its complete consumer
proof exists; functional whole-owner reconciliation is not that proof.
"""
import contextlib
import copy
import json
import pytest
from tests.restore_workflow import persistent_session as fixtures
from tests.restore_workflow.fixture import SOURCE,ROOT,real_server,fresh_server
from tests.restore_workflow.cases import mutate,undo,source,OperationRefusal
from tests.test_restore_caller_session import MemberSession
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.disasm import restoration_append as append

@contextlib.contextmanager
def scene(tmp_path,disk,count,monkeypatch):
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    from tests import test_disk_set
    metadata=target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))
    text=SOURCE.read_text()
    metadata['seeded_code_entrypoints']=[{'hunk':0,'addr':44+4*n,'name':f'unrelated_{n}',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent public routine.'} for n in range(count)]
    text+=''.join(f'\nunrelated_{n}: moveq #0,d0\n rts\n' for n in range(count))
    monkeypatch.setattr(fixtures,'_fixture_source',lambda *args:(text,copy.deepcopy(metadata)))
    original_fixture=test_disk_set.fixture
    monkeypatch.setattr(test_disk_set,'fixture',lambda *a,**kw:original_fixture(*a,**{**kw,'return_offset':20}))
    with fixtures.fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        if disk:fixture={**fixture,'media_paths':route['media_paths']}
        c=MemberSession(origin,fixture)
        base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            path=tmp_path/'oracle-original.bin';path.write_bytes(current.raw)
        # Independent native oracle bytes; never input authority or a save path.
        c.fixture={**fixture,'original':path}
        yield c,route,base

@pytest.mark.parametrize('disk',[False,True])
def test_normal_static_expression_owned_lifecycle(tmp_path,disk,monkeypatch,record_property):
    from tests.restore_workflow import families
    with scene(tmp_path,disk,0,monkeypatch) as (c,route,base):
        compare=families.clean_reopen_agreement;proofs=[]
        def compare_and_verify(session):
            result=compare(session)
            # Freeze the changed pointer state, before any inverse, rather
            # than crediting the unchanged admission as output verification.
            proof=session.call('verify',expected_revision=session.ready()['revision'],
                **({} if disk else {'binary_assets':True}))
            assert proof['exact'];proofs.append(proof)
            return result
        monkeypatch.setattr(families,'clean_reopen_agreement',compare_and_verify)
        result=families.element_reference(c)
        assert c.ready()['revision']==base
        assert len(proofs)==1 and proofs[0]['revision']!=base
        record_property('owned_static_lifecycle',json.dumps({'disk':disk,**result,'frozen':proofs[0]}))

@pytest.mark.parametrize('disk',[False,True])
def test_normal_annotation_subject_inverse_and_conflict(tmp_path,disk,monkeypatch):
    with scene(tmp_path,disk,0,monkeypatch) as (c,route,base):
        before=source(c)
        rename=mutate(c,'label.rename',{'name':'renamed_records'},offset=28,row_kind='label')
        note=mutate(c,'comment.edit',{'text':'Surviving independent source annotation.'},offset=12)
        undo(c,rename['action'])
        assert 'Surviving independent source annotation.' in str(c.call('inspect',source_offset=12))
        with fresh_server() as (origin,_):
            cold=MemberSession(origin,c.fixture)
            undo(cold,note['action'])
            assert cold.ready()['revision']==base and source(cold)==before
        first=mutate(c,'comment.edit',{'text':'First authored note.'},offset=12)
        replacement=mutate(c,'comment.edit',{'text':'Changed by the other client.'},offset=12)
        head=c.ready()['revision']
        with pytest.raises(OperationRefusal,match='conflict'):
            undo(c,first['action'])
        assert c.ready()['revision']==head
        undo(c,replacement['action']);undo(c,first['action'])
        assert c.ready()['revision']==base

@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('count',[0,64])
def test_normal_plain_label_affected_work_remains_red(tmp_path,disk,count,monkeypatch,record_property):
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    with scene(tmp_path,disk,count,monkeypatch) as (c,route,base):
        def forbidden(*args,**kw):
            raise AssertionError('AUTHORED LABEL FRONTIER: complete name/consumer proof missing; whole-owner document read')
        monkeypatch.setattr(AppendCurrent,'document',forbidden)
        from tests.restore_workflow.scope import measured,set_phase
        from tests.restore_workflow.index_budget import violations
        from amiga_reversing.tools.definition_append_store import AppendStore
        value=AppendStore.value;seen=[]
        def selected(store,key,ref,**kwargs):
            if '\x1fr\x1faccepted_source_program\x1f' in key:
                offset=int(key.rsplit(':',1)[1],16);seen.append(offset)
                assert offset==0,'unrelated source payload entered the selected naming workflow'
            if '\x1fr\x1fsource_globals/labels\x1f' in key:
                offset=int(key.rsplit(':',1)[1],16)
                assert offset in (0,28),'unrelated definition payload entered label-row selection'
            return value(store,key,ref,**kwargs)
        monkeypatch.setattr(AppendStore,'value',selected)
        with measured(read_sets=True,allocation_counts=True) as work:
            set_phase('normal_label_save')
            saved=mutate(c,'label.rename',{'name':'bounded_records'},offset=28,row_kind='label')
            set_phase('normal_current_views')
            assert 'bounded_records' in str(c.call('inspect',expected_revision=saved['revision'],source_offset=0,include_outgoing_references=True))
            selected_label=c.call('inspect',expected_revision=saved['revision'],source_offset=28,row_kind='label')
            assert selected_label['source_definition_row']['label']=='bounded_records'
            incoming=c.call('query',expected_revision=saved['revision'],kind='references',source_offset=28,direction='incoming')
            assert incoming['reference_scope']=='selected_owned_bindings'
            assert any(r['source_offset']==0 for r in incoming['items'])
        assert seen
        record_property('normal_binding_label_work',json.dumps({'disk':disk,'count':count,'work':work,'violations':violations(work),'source_offsets':sorted(set(seen)),'reconciliation':saved['job']['reconciliation']}))
        assert not violations(work),violations(work)

@pytest.mark.parametrize('mutation',['missing','wrong_owner','wrong_site','wrong_kind','unknown'])
def test_static_expression_requires_exact_native_producer(mutation):
    from amiga_reversing.tools.source_definition_records import expression_producer
    row={'kind':3,'source_section_index':0,'source_offset':40,'operand_index':0,'source_producer':[0,40,3,0]}
    assert expression_producer(row,required=True)==(0,40,3,0)
    if mutation=='missing':row.pop('source_producer')
    elif mutation=='wrong_owner':row['source_producer'][0]=1
    elif mutation=='wrong_site':row['source_producer'][1]=44
    elif mutation=='wrong_kind':row['source_producer'][2]=1
    else:row['source_producer']=None
    with pytest.raises(ValueError,match='producer'):
        expression_producer(row,required=True)

@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('damage',['missing','wrong_owner'])
def test_normal_static_capture_refuses_missing_or_foreign_producer(tmp_path,disk,damage,monkeypatch):
    from amiga_reversing.tools import source_definition_records as sr
    from tests.restore_workflow.families import act
    with scene(tmp_path,disk,0,monkeypatch) as (c,route,base):
        act(c,'target.data_block.layout.create',{'layout_id':'contract_receiver','hunk':0,
            'source_start':40,'source_end':44,'name':'contract_receiver','default_unit':'long'})
        act(c,'target.data_block.element.set',{'layout_id':'contract_receiver','offset':0,'width':4,'kind':'scalar'})
        head=c.ready()['revision'];capture=sr.capture_source_definitions;visited=[]
        def damaged(*args,**kwargs):
            document=capture(*args,**kwargs)
            for row in document['source_globals']['expressions']:
                if row['kind']==3:
                    visited.append(row['source_offset'])
                    if damage=='missing':row.pop('source_producer')
                    else:row['source_producer']=[1,*row['source_producer'][1:]]
            return document
        monkeypatch.setattr(sr,'capture_source_definitions',damaged)
        with pytest.raises(OperationRefusal,match='producer'):
            act(c,'target.data_block.element.interpret_ref',{'layout_id':'contract_receiver','offset':0,'width':4,
                'reference_kind':'absolute','target_hunk':0,'target_offset':28,'source_value':0x101c,'runtime_address':0x101c})
        assert visited==[40]
        assert c.ready()['revision']==head

@pytest.mark.parametrize('disk',[False,True])
def test_annotation_publisher_preserves_authored_row_order(tmp_path,disk,monkeypatch):
    """Supplemental publisher discriminator; normal client lifecycles above
    remain the acceptance route. A set of touched keys is not authored order.
    """
    from amiga_reversing.tools.definition_mutation_batch import MutationBatch
    from amiga_reversing.tools import definition_owned_program as owned
    with scene(tmp_path,disk,0,monkeypatch) as (c,route,base):
        keys=[owned.key(0,n) for n in (0,4,8,12)]
        # Deliberately differ from hash iteration in this actual interpreter.
        keys=list(reversed(list(set(keys))))
        rows=[{'addr':int(k.split(':')[1],16),'hunk':0,'comment':'Authored '+k} for k in keys]
        with resources.operation():
            current=append.open_current(c.fixture['root'],route,ROOT)
            batch=MutationBatch.prepare(current,(),{'source':keys},
                annotations={'path':'policy/entry_comments','keys':keys,'before':[],'after':rows,
                    'source_claims':{k:None for k in keys}},
                semantic={'declarations':{'before':[],'after':[]},'proof_keys':[],'authored':[]})
            changed=current.publish_batch(batch)
            assert changed.value('policy/entry_comments')==rows
            action=changed.commit_profile['action_id']
        for row in rows:
            assert row['comment'] in str(c.call('inspect',source_offset=row['addr']))
        restored=c.call('rollback',expected_revision=c.ready()['revision'],action_id=action)
        assert restored['revision']==base
