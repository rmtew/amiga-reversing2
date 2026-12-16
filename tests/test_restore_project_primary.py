"""Connected primary contract on normal fresh public Restore fixtures."""
import pytest
from tests.test_restore_append_region_frontier import case,Client,admit,read_current
from tests.restore_workflow.fixture import real_server
from amiga_reversing.tools import definition_resources as resources


def test_one_primary_claim_per_accepted_record(tmp_path):
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture)
            keys=list(current.store.keys(current.tree,current.owner+'\x1f'))
            assert not any('\x1fm\x1f' in key for key in keys),'PRIMARY: separate persisted claim/value projections'
            assert current.value('policy/custom_structs')


def test_normal_project_callable_cone_and_exact_inverse(tmp_path,monkeypatch):
    from tests.test_current_component_composition import external_call_project,preserving_a0_contract,require_coupled_project_publication
    import copy
    with external_call_project(tmp_path,same_address_control=True) as f,real_server() as origin:
        f={**f,'storage_backend':'append-first'};c=Client(origin,f)
        c.call('state',migrate_current_definitions=True,member_id='main',media_paths=f['media_paths'])
        def summary(owner,value):
            row=c.call('inspect',member_id=owner,source_offset=0)
            return c.complete(c.call('interpret',member_id=owner,expected_revision=row['revision'],
                command_id='target.function_summary.add',context=row['target_context'],parameters=value,
                evidence={'reason':'Real admitted cross-owner dependency.','evidence_refs':[row['locator']['row_key']]}),member_id=owner)
        direct=summary('overlay',preserving_a0_contract())
        summary('main',{'hunk':0,'callable_kind':'import','call_site':0,'callee':{'canonical_owner':'overlay',
            'entry_offset':0,'function_summary_id':direct['action']['function_summary']['function_summary_id']}})
        before=c.call('state');assert 'Pair_second' in str(c.call('inspect',member_id='main',source_offset=6))
        changed=copy.deepcopy(preserving_a0_contract())
        for r in changed['effects']['registers']['locations']:
            if r['location']['register']=='A0':r['effect']='clobbered'
        from amiga_reversing.tools.definition_append_store import AppendStore
        value=AppendStore.value;reads=[]
        def affected_only(store,key,ref,**kw):
            if kw.get('body'):
                reads.append(key)
                assert not key.startswith(('extra_0\x1f','palette\x1f')),'unrelated owner primary payload read'
            return value(store,key,ref,**kw)
        with monkeypatch.context() as local,require_coupled_project_publication(f,before) as seen:
            local.setattr(AppendStore,'value',affected_only)
            saved=summary('overlay',changed)
            for owner,offset in (('main',6),('overlay',0)):
                current=c.call('inspect',member_id=owner,source_offset=offset,include_outgoing_references=True,
                    expected_revision=saved['revision'])
                assert current['revision']==saved['revision']
                definitions=c.call('query',member_id=owner,kind='definitions',path='policy/function_summaries')
                assert definitions['items']
        assert any(k.startswith('main\x1f') for k in reads) and any(k.startswith('overlay\x1f') for k in reads)
        after=c.call('state')
        assert len(seen['coupled_roots'])==1 and after['owners']['main']!=before['owners']['main']
        assert after['owners']['overlay']!=before['owners']['overlay']
        assert after['owners']['extra_0']==before['owners']['extra_0']
        assert 'Pair_second' not in str(c.call('inspect',member_id='main',source_offset=6))
        from amiga_reversing.disasm.restoration_current import open_current
        from tests.restore_workflow.fixture import ROOT
        with resources.operation():
            exact=read_current(f).root_binding
            frozen=open_current(f['root'],project_root=ROOT,revision=exact)
            assert frozen.root_binding==exact and frozen.store.project.revision==after['revision']
            assert 'Pair_second' in str(open_current(f['root'],project_root=ROOT,
                revision=before['revision']).document()['source_selections'])
        c.call('rollback',member_id='overlay',expected_revision=after['revision'],action_id=saved['action']['action_id'])
        assert c.call('state')['revision']==before['revision']


def test_primary_metadata_selection_skips_source_body(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_owned_program as owned
    from amiga_reversing.tools.definition_append_current import rk
    from amiga_reversing.tools.definition_append_store import AppendStore
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture);key=owned.key(0,start+44);full=rk(current.owner,owned.GROUP,key)
            value=AppendStore.value;seen=[]
            def guarded(store,name,ref,**kw):
                if name==full and kw.get('body'):seen.append(name);raise AssertionError('actual source body read')
                return value(store,name,ref,**kw)
            monkeypatch.setattr(AppendStore,'value',guarded)
            descriptor=current.manifest['groups'][owned.GROUP]['chunks'][key]
            assert descriptor['source_site_size']>0 and not seen
            with pytest.raises(AssertionError,match='actual source body read'):current.record(owned.GROUP,key)
            assert seen
