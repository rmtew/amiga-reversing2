"""A namespace is an explicit portable source snapshot, never an edit journal."""
import json,hashlib,shutil,tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from tests.restore_workflow.fixture import ROOT,project_fixture,fresh_server
from tests.restore_workflow.cases import check,source,mutate,undo,OperationRefusal

ASM=' SECTION code,code\n ORG $1000\n moveq #1,d0\n bra.w finish\nfinish:\n rts\nraw:\n dc.w $4E75,$A55A\nother:\n moveq #2,d1\n rts\n'
FIELDS={'seeded_code_labels':[dict(hunk=0,addr=a,name=n,seed_origin='manual_analysis',review_status='seeded',citation='Explicit public imported namespace.') for a,n in
    ((0,'Original'),(6,'Original\\.done'),(8,'Original\\.raw'),(12,'Other'),(14,'Other\\.done'))],
 'seeded_code_entrypoints':[dict(hunk=0,addr=12,name='Other',seed_origin='manual_analysis',review_status='seeded',citation='Independent public code root.')]}


def tree(root):return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('*') if p.is_file()}


def request(c,namespace,*,owner=None,member=None,offset=0,name='Restored'):
    return dict(expected_revision=c.ready()['revision'],namespace_revision=namespace,canonical_owner=owner or c.fixture['target'],source_offset=offset,name=name,
        **({} if member is None else {'member_id':member}))


def no_writes(c,args):
    before=tree(c.fixture['root']);head=c.ready()['revision'];text=source(c)
    result=c.call('plan_local_scopes',**args)
    check(c.ready()['revision']==head and source(c)==text and tree(c.fixture['root'])==before,'planning mutated source, facts, journals or objects')
    check(result['writes_performed'] is False and result['code_admission_changed'] is False,'plan claims a mutation')
    check(result['namespace_revision']==args['namespace_revision'] and result['expected_revision']==head,'plan lost namespace/current revision')
    check(result['canonical_owner']==args['canonical_owner'],'plan lost canonical ownership')
    return result


def refuse(c,args,why):
    before=tree(c.fixture['root']);head=c.ready()['revision']
    try:c.call('plan_local_scopes',**args)
    except OperationRefusal:pass
    else:raise AssertionError('accepted '+why)
    check(c.ready()['revision']==head and tree(c.fixture['root'])==before,'refusal mutated project: '+why)


def inspect_plan(plan):
    check([e['parameters'] for e in plan['entries']]==[{'name':'Restored'},{'name':'.done','scope':'local','owner_offset':0}],'plan did not produce exact shared rename proposals')
    check([(r['source_offset'],r['reason']) for r in plan['deferred']]==[(8,'not_an_accepted_instruction_boundary')],'raw candidate-looking bytes were promoted or lost')
    check(plan['complete'] is False,'deferred raw label was silently called complete')
    check(all(e['command_id']=='label.rename' for e in plan['entries']),'plan invented a new writer')
    check(all('Other' not in json.dumps(e) for e in plan['entries']),'unrelated namespace joined plan')


def local_scope_plans(parent):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'scope.s';path.write_text(ASM)
        with project_fixture(source_path=path,metadata_fields=FIELDS) as f:
            c=type(parent)(parent.origin,f);c.requests=parent.requests;c.call('state',migrate_current_definitions=True)
            namespace=c.ready()['revision'];original=source(c)
            # Current definitions and original input suffice. Legacy state is deliberately unusable.
            (f['root']/'target_metadata.json').write_text('not current authority')
            (f['root']/'manual_actions.jsonl').write_text('not current authority')
            args=request(c,namespace)
            with patch('amiga_reversing.disasm.disk_set_state.plan_member_local_scopes',side_effect=AssertionError('legacy plan dispatch')):
                plan=no_writes(c,args)
            inspect_plan(plan);check(no_writes(c,args)==plan,'same immutable inputs changed plan')
            gated_plan_movement(c,args)
            with fresh_server() as (origin,counts):
                fresh=type(c)(origin,f);fresh.requests=c.requests;check(fresh.call('plan_local_scopes',**args)==plan,'fresh plan differs')
            check(not any(counts.values()),'planning replayed or rediscovered analysis')
            for bad in ({'canonical_owner':'another-owner'},{'namespace_revision':'0'*64},{'source_offset':3},{'name':'.bad'},{'namespace_revision':None},{'name':'Other'},{'namespace_owner_offset':12}):
                refuse(c,{**args,**bad},'wrong binding, invalid boundary, name collision or hidden override')
            unrelated=mutate(c,'comment.edit',{'text':'Independent scope-plan note.'},offset=12)
            refuse(c,args,'stale expected revision')
            refreshed=no_writes(c,request(c,namespace));inspect_plan(refreshed)
            check(refreshed['namespace_revision']==namespace and refreshed['expected_revision']!=namespace,'explicit prior namespace was replaced with current names')
            check('Independent scope-plan note.' in source(c),'planning lost unrelated annotation')
            undo(c,unrelated['action']);check(c.ready()['revision']==namespace and source(c)==original,'plan workflow inverse differs')
            proof=c.call('verify',expected_revision=namespace);check(proof['exact'] and proof['framework_exact'],'read-only source failed independent rebuild')
    disk_route(parent)
    return dict(portable_namespace=True,stable_plan=True,zero_mutation=True,accepted_boundaries=True,isolated=True,stale_wrong_owner_refused=True,fresh_reopen=True,no_legacy_authority=True,gated_stale_refused=True,
        scope='Source spelling/ownership proposal only. No apply, code admission, routine-boundary inference or runtime evidence.')


def disk_route(parent):
    from tests.test_disk_set import fixture
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    with tempfile.TemporaryDirectory() as folder:
        root=Path(tempfile.mkdtemp(prefix='restore_scopes_',dir=ROOT/'targets'));root.rmdir()
        raw,_=assemble_platform_source_text_with_c_backend('amiga-raw',ASM,project_root=ROOT)
        _,root,paths,_=fixture(Path(folder),project_root=ROOT,target_name=root.name,main_data=raw,main_text=ASM,return_offset=6,
            main_metadata={**target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=())),**FIELDS})
        try:
            from tests.restore_workflow.fixture import disk_session_fixture
            c=type(parent)(parent.origin,disk_session_fixture(root,paths,member_id='main'));c.requests=parent.requests;c.call('state',migrate_current_definitions=True,media_paths=paths)
            namespace=c.ready()['revision']
            for child in root.iterdir():
                if child.name=='.restore-current':continue
                if child.is_dir():shutil.rmtree(child)
                else:child.unlink()
            args=request(c,namespace,owner='main',member='main');args['media_paths']=paths
            source(c);plan=no_writes(c,args);inspect_plan(plan)
            check(no_writes(c,args)==plan,'disk plan not deterministic')
            refuse(c,{**args,'member_id':'overlay'},'same-address independent owner')
            refuse(c,{**args,'member_id':'return_view'},'owner outside selected view')
            with fresh_server() as (origin,counts):
                fresh=type(c)(origin,c.fixture);fresh.requests=c.requests;check(fresh.call('plan_local_scopes',**args)==plan,'fresh disk namespace binding changed')
            check(not any(counts.values()),'disk planning repeated analysis')
        finally:shutil.rmtree(root,ignore_errors=True)


def gated_plan_movement(c,args):
    from amiga_reversing.disasm import restoration_current_scopes as scopes
    entered=threading.Event();release=threading.Event();original=scopes.plan
    def gated(*pos,**kw):
        result=original(*pos,**kw);entered.set()
        if not release.wait(60):raise AssertionError('plan gate watchdog')
        return result
    with ThreadPoolExecutor(max_workers=2) as pool,patch.object(scopes,'plan',gated):
        waiting=pool.submit(c.call,'plan_local_scopes',**args)
        try:
            check(entered.wait(30),'normal plan did not reach deterministic gate')
            save=pool.submit(mutate,c,'comment.edit',{'text':'Saved while proposal was gated.'},offset=12).result(timeout=30)
            after_save=tree(c.fixture['root'])
        finally:release.set()
        try:waiting.result(timeout=30)
        except OperationRefusal as exc:check('stale_revision' in str(exc),'plan had no explicit moved-subject refusal')
        else:raise AssertionError('plan returned as current after foreground save')
    check(tree(c.fixture['root'])==after_save and 'Saved while proposal was gated.' in source(c),'planner wrote state or lost the foreground edit')
    undo(c,save['action'])
