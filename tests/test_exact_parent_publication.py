"""Normal exact-parent transaction, with the missing keyed frontier kept red."""
import contextlib
import json
import threading
import time
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_components as cc,definition_type_scopes as scopes
from amiga_reversing.tools.definition_revisions import RevisionStore
from tests.restore_workflow.fixture import real_server,fresh_server
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured,set_phase


@contextlib.contextmanager
def final_guard_scope():
    local=threading.local();observed={'locked_reopens':0,'locked_derivations':0,'locked_families':0}
    lock=RevisionStore._lock;construct=cc.CurrentDefinitions.__init__;derive=cc.ScopedComponentUpdate._derive_changes;deps=scopes.dependencies
    @contextlib.contextmanager
    def held(store,*,exclusive):
        with lock(store,exclusive=exclusive):
            old=getattr(local,'exclusive',False);local.exclusive=exclusive or old
            try:yield
            finally:local.exclusive=old
    def opening(*args,**kw):
        if getattr(local,'exclusive',False):observed['locked_reopens']+=1;raise AssertionError('semantic facade rebuilt under lock')
        return construct(*args,**kw)
    def deriving(*args,**kw):
        if getattr(local,'exclusive',False):observed['locked_derivations']+=1;raise AssertionError('semantic result rederived under lock')
        return derive(*args,**kw)
    def families(*args,**kw):
        if getattr(local,'exclusive',False):observed['locked_families']+=1;raise AssertionError('dependency families rebuilt under lock')
        return deps(*args,**kw)
    with patch.object(RevisionStore,'_lock',held),patch.object(cc.CurrentDefinitions,'__init__',opening), \
         patch.object(cc.ScopedComponentUpdate,'_derive_changes',deriving),patch.object(scopes,'dependencies',families):yield observed


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('extra',[0,64])
def test_normal_exact_parent_certified_outside_lock(tmp_path,disk,extra,record_property):
    with fixture_case(tmp_path,disk,extra_code=extra) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',source_offset=6,**route)
        with final_guard_scope() as guarded,measured(read_sets=True,allocation_counts=True) as work:
            set_phase('exact_parent_save')
            began=time.perf_counter()
            pending=c.call('interpret_batch',expected_revision=base,
                entries=field_batch(row,'exact_parent',comment='Atomic exact-parent note.'),**route)
            foreground=time.perf_counter()-began
            saved=c.complete(pending,**({'member_id':route['member_id']} if disk else {}))
            durable=time.perf_counter()-began
            set_phase('exact_current_readback')
            seen=c.call('inspect',expected_revision=saved['revision'],source_offset=6,**route)
            usable=time.perf_counter()-began
        assert 'Pair_exact_parent' in seen['instructions']['items'][0]['text']
        assert 'Atomic exact-parent note.' in str(seen)
        assert all(value==0 for value in guarded.values())
        with fresh_server() as (fresh,_):
            reopened=Session(fresh,f)
            assert 'Pair_exact_parent' in str(reopened.call('inspect',source_offset=6,**route))
            assert reopened.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==base
        total={}
        for name,values in work.items():
            if name.startswith('__'):continue
            for k,v in values.items():
                if type(v) in (int,float):total[k]=total.get(k,0)+v
        assert total.get('native_tool_auth_read_bytes_under_lock',0)>0,'final mutable-tool guard not observed'
        record_property('exact_parent_save',json.dumps({'disk':disk,'extra_code':extra,'guarded':guarded,'work':total,
            'clocks':{'foreground_seconds':foreground,'durable_seconds':durable,'usable_seconds':usable,
                      'pending':bool(pending.get('pending')),'instrumented':True,'budget_qualification':False},
            'logical_verification':saved['commit_profile'].get('logical_verification')},sort_keys=True))


@pytest.mark.parametrize('disk',[False,True])
def test_ordinary_subject_requires_complete_keyed_namespace_frontier(tmp_path,disk,record_property):
    """Intended red unless actual authoritative coverage, never digest refresh."""
    from amiga_reversing.tools.source_identifier_records import CONTRACT
    snapshots=[];real=scopes._dependency_guard
    def observed(*a,**kw):
        guard=real(*a,**kw)
        snapshots.append({'keyed_policy':guard.primary_policy_reads,'keyed_labels':guard.primary_label_reads,
            'whole_families':list(guard.strict_names)})
        return guard
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',source_offset=6,**route)
        with patch.object(scopes,'_dependency_guard',observed):
            saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'frontier'),**route),
                **({'member_id':route['member_id']} if disk else {}))
        assert 'Pair_frontier' in str(c.call('inspect',source_offset=6,**route))
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==base
        record_property('keyed_namespace_frontier',json.dumps({'disk':disk,'guards':snapshots,'ordinary_identifier_coverage':CONTRACT},sort_keys=True))
        assert snapshots and all(s['keyed_policy'] and s['keyed_labels'] for s in snapshots), 'ordinary admitted subject lacks complete keyed label/namespace claims; broad guard must remain'


@pytest.mark.parametrize('disk',[False,True])
def test_unproved_namespace_absence_cannot_survive_a_real_name_claim(tmp_path,disk):
    """A competing authored name outside the reader cannot be called absent.

    This is the safety control for the red keyed-frontier gate. Ordinary
    partial producer coverage must keep its conservative namespace dependency.
    """
    from tests.restore_workflow.cases import OperationRefusal
    entered,release=threading.Event(),threading.Event()
    original=cc.ScopedComponentUpdate.stage
    def gate(update,live,**kw):
        result=original(update,live,**kw)
        if not entered.is_set():entered.set();assert release.wait(20),'publication gate watchdog'
        return result
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',source_offset=6,**route)
        with patch.object(cc.ScopedComponentUpdate,'stage',gate):
            pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'frontier'),**route)
            try:
                assert entered.wait(15),'normal semantic result did not reach publication'
                label=c.call('inspect',source_offset=12,row_kind='label',**route)
                command=next(r for r in label['commands']['commands'] if r['command_id']=='label.rename')
                named=c.complete(c.call('interpret',expected_revision=base,command_id='label.rename',
                    context=command['target_context'],parameters={'name':'Pair_frontier'},
                    evidence={'reason':'Real competing declaration outside the pending reader.',
                              'evidence_refs':[label['locator']['row_key']]},**route),
                    **({'member_id':route['member_id']} if disk else {}))
            finally:release.set()
            with pytest.raises(OperationRefusal,match='conflict|changed|stale'):c.complete(pending,**({'member_id':route['member_id']} if disk else {}))
        with fresh_server() as (fresh,_):
            r=Session(fresh,f)
            assert 'Pair_second' in str(r.call('inspect',source_offset=6,**route))
            assert 'Pair_frontier' in str(r.call('inspect',source_offset=12,row_kind='label',**route))
            action=named.get('action') or named['actions'][0]
            assert r.call('rollback',expected_revision=named['revision'],action_id=action['action_id'],**route)['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_borrowed_parent_keeps_final_original_byte_guard(tmp_path,disk):
    from pathlib import Path
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.cases import OperationRefusal
    check=resources.before_publish;changed=[]
    def mutate_then_check():
        frame=resources.current()
        if not changed:
            paths=[Path(p) for p,(_,_,category) in frame.files.items() if category=='original-input']
            assert paths,'borrowed parent omitted actual original from the final input set'
            path=paths[0];raw=path.read_bytes();mode=path.stat().st_mode
            changed.append((path,raw,mode));path.chmod(0o600)
            path.write_bytes(bytes([raw[0]^1])+raw[1:])
        return check()
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        head=(f['root']/'.restore-current/HEAD').read_bytes()
        row=c.call('inspect',source_offset=6,**route)
        try:
            with patch.object(resources,'before_publish',mutate_then_check),pytest.raises(OperationRefusal):
                c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'late_input'),**route),
                    **({'member_id':route['member_id']} if disk else {}))
            assert changed and (f['root']/'.restore-current/HEAD').read_bytes()==head
        finally:
            for path,raw,mode in changed:path.write_bytes(raw);path.chmod(mode)
        with fresh_server() as (fresh,_):
            r=Session(fresh,f)
            assert r.call('state',**route)['revision']==base
            assert 'Pair_second' in str(r.call('inspect',source_offset=6,**route))
