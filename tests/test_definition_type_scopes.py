"""Portable scalar-layout ownership: durable updates, misses and invalidation."""
import contextlib
import copy

import pytest

from amiga_reversing.disasm.restoration_current import _source, admit, open_current
from amiga_reversing.disasm.restoration_current_semantics import undo
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_type_scopes as scopes
from tests.restore_workflow.fixture import ROOT, nominal_pair_metadata, project_fixture


@contextlib.contextmanager
def owner(tmp_path, *, missing=False, offset=0):
    path=tmp_path/'closed.s'
    prefix=' bra.w helper\nhelper:\n' if offset else ''
    path.write_text(' SECTION code,code\n ORG $1000\n'+prefix+' move.w 2(a0),d0\n rts\n dc.w 0\n')
    metadata=nominal_pair_metadata(entry=offset)
    if missing:metadata['custom_structs'][0]['fields']=[]
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture:
        admit(fixture['root'],project_root=ROOT)
        yield fixture,open_current(fixture['root'],project_root=ROOT)


def save(fixture,current,command,parameters):
    pending={}
    result=scopes.save(current,fixture['root'],_source(fixture['root'],ROOT),
        [(command,parameters)],pending=pending)
    assert pending['scope']=='closed_scalar_type_owners'
    assert pending['reconciliation']['ordinary_work']['decoded_instruction_visits']==2
    return result


@pytest.mark.parametrize('missing',[False,True])
@pytest.mark.parametrize('offset',[0,4])
def test_save_reopen_clean_equality_and_inverse_preserve_comment(tmp_path,missing,offset):
    with owner(tmp_path,missing=missing,offset=offset) as (fixture,current):
        before=current.revision
        if missing:
            command='target.custom_struct_field.add'
            parameters={'struct_name':'Pair','name':'second','offset':2,'type':'WORD','size':2}
        else:
            command='target.custom_struct_field.remove'
            parameters={'struct_name':'Pair','offset':2}
        changed=save(fixture,current,command,parameters)
        fresh=open_current(fixture['root'],project_root=ROOT)
        assert fresh.revision==changed.revision
        document=fresh.document()
        reference,artifact,_=dc.migrate(fixture['original'],document['policy'],member=document['member'],
            source_revision='scope-clean-control',load_address=0x1000,entry_address=0x1000,
            capture_source_definitions=True)
        with contextlib.closing(artifact):
            for field in ('source_selections','source_globals','source_presentation'):
                assert document[field]==reference[field]
        # The source input definition survives, so an inverse field edit uses
        # the same native miss/resolve path rather than rediscovering the owner.
        if missing:
            inverse=save(fixture,fresh,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        else:
            inverse=save(fixture,fresh,'target.custom_struct_field.add',{
                'struct_name':'Pair','name':'second','offset':2,'type':'WORD','size':2})
        assert inverse.revision==before
        changed=save(fixture,inverse,command,parameters)
        annotated=changed.add_comment(offset=0,text='Preserved independent annotation.',expected_revision=changed.revision)
        reverted=undo(annotated,before,changed.revision,directory=fixture['root'],source=_source(fixture['root'],ROOT))
        assert 'Preserved independent annotation.' in str(reverted.document()['policy']['entry_comments'])
        assert reverted.value('source_selections')==current.value('source_selections')


def test_changed_or_missing_dependency_refuses_before_publication(tmp_path):
    with owner(tmp_path) as (fixture,current):
        document=current.document()
        document['policy']['entry_register_seeds']=[]
        document=dc.seal({**document,'admission_policy_sha256':dc.sha(dc.canonical(document['policy']))})
        # Preserve the accepted source; changing the semantic seed must make
        # the old portable owner unusable, even though the bytes did not move.
        changed=current.prepare_update(document).commit()
        head=changed.revision
        with pytest.raises(scopes.WiderAnalysisRequired,match='dependencies changed'):
            save(fixture,changed,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        assert changed.store.resolve_head()==head


def test_concurrent_semantic_publication_refuses_and_keeps_annotation(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_components as cc
    with owner(tmp_path) as (fixture,current):
        commit=cc.ScopedComponentUpdate.commit
        saved=[]
        def race(update):
            annotated=current.add_comment(offset=0,text='Foreground survives.',expected_revision=current.revision)
            # A real conflicting semantic definition, not a blanket busy flag.
            groups=annotated.manifest['groups']
            candidate=copy.deepcopy(annotated.value('policy/entry_register_seeds'))
            candidate[0]['struct_name']='Different'
            saved.append(cc.ScopedComponentUpdate(annotated,{
                'policy/entry_register_seeds':cc._group(annotated.store.root,['policy','entry_register_seeds'],candidate)},
                {'policy/entry_register_seeds':groups['policy/entry_register_seeds']}))
            commit(saved[0])
            return commit(update)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'commit',race)
        with pytest.raises(cc.DefinitionDependencyConflict,match='entry_register_seeds'):
            save(fixture,current,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        fresh=open_current(fixture['root'],project_root=ROOT)
        assert 'Foreground survives.' in str(fresh.value('policy/entry_comments'))
        assert fresh.value('policy/entry_register_seeds')[0]['struct_name']=='Different'


def test_original_local_result_reconciles_first_comment_without_retry(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_components as cc
    with owner(tmp_path) as (fixture,current):
        commit=cc.ScopedComponentUpdate.commit;native=scopes.window;calls=[]
        def count(*args,**kwargs):
            calls.append(1)
            return native(*args,**kwargs)
        def race(update):
            current.add_comment(offset=0,text='First foreground comment.',expected_revision=current.revision)
            return commit(update)
        monkeypatch.setattr(scopes,'window',count)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'commit',race)
        changed=save(fixture,current,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        assert len(calls)==1 and changed.commit_profile['reconciled_components']==1
        fresh=open_current(fixture['root'],project_root=ROOT)
        assert 'First foreground comment.' in str(fresh.value('policy/entry_comments'))
        assert fresh.value('policy/custom_structs')[0]['fields']==[]
        assert all('Pair_second' not in str(row) for row in fresh.value('source_selections'))
