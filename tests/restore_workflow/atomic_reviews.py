"""Normal current review batch: one frozen subject, one atomic evidence file."""
import tempfile,shutil,hashlib
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from tests.restore_workflow.fixture import ROOT,project_fixture,fresh_server
from tests.restore_workflow.cases import check,source,mutate,undo,OperationRefusal
from amiga_reversing.disasm import restoration_verification as verification


def files(c):
    directory=verification._directory(c.fixture['target'],project_root=ROOT)
    return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in directory.glob('*.json')}


def refused(c,args,why):
    before=files(c);revision=c.ready()['revision']
    try:c.call('review_batch',**args)
    except OperationRefusal:pass
    else:raise AssertionError('accepted '+why)
    check(files(c)==before and c.ready()['revision']==revision,'partial review/write on '+why)


def body(c,ids,proof,**kwargs):return dict(expected_revision=c.ready()['revision'],action_ids=ids,decision='accept',reason='Exact frozen source only; no gameplay or broader semantic acceptance.',verification_id=proof['receipt_id'],**kwargs)


def checked(c,result,ids,proof,*,member=None):
    receipt=result.get('receipt');check(isinstance(receipt,dict),'batch did not publish one receipt')
    check(receipt['selected_action_ids']==ids and receipt['verification_id']==proof['receipt_id'],'batch selection/proof changed')
    check([d['action_id'] for d in result['decisions']]==ids and all(d['action']=='accept_fact' for d in result['decisions']),'missing/partial decisions')
    check(len({d['decision_id'] for d in result['decisions']})==len(ids),'decision identities ambiguous')
    check(all(d['receipt_id']==receipt['receipt_id'] for d in result['decisions']),'batch decisions were persisted independently')
    routing={} if member is None else {'member_id':member}
    read=c.call('query',kind='review_receipt',receipt_id=receipt['receipt_id'],**routing)
    check(read['receipt']==receipt and read['is_current'] is True,'normal receipt readback differs')
    with fresh_server() as (origin,counts):
        fresh=type(c)(origin,c.fixture);fresh.requests=c.requests
        again=fresh.call('query',kind='review_receipt',receipt_id=receipt['receipt_id'],**routing)
        check(again['receipt']==receipt and again['is_current'] is True,'fresh reopen lost batch evidence')
        a=fresh.call('export',revision=c.ready()['revision']);b=c.call('export',revision=c.ready()['revision'])
        check(a['source_text']==b['source_text'] and a.get('package')==b.get('package'),'review changed source on fresh reopen')
    check(not any(counts.values()),'review readback replayed or discovered analysis')
    return receipt


def atomic_reviews(parent):
    with project_fixture() as f:
        c=type(parent)(parent.origin,f);c.requests=parent.requests;c.call('state',migrate_current_definitions=True)
        base=c.ready()['revision'];original=source(c)
        a=mutate(c,'comment.edit',{'text':'Reviewed caller.'},offset=12)
        b=mutate(c,'comment.edit',{'text':'Reviewed helper.'},offset=22)
        ids=[a['action']['action_id'],b['action']['action_id']]
        proof=c.call('verify',expected_revision=c.ready()['revision']);check(proof['exact'] and proof['framework_exact'],'raw frozen proof is not independently exact');args=body(c,ids,proof)
        before=files(c);text=source(c)
        with patch('amiga_reversing.disasm.restoration._review_batch',side_effect=AssertionError('legacy review dispatch')):
            result=c.call('review_batch',**args)
        check(len(files(c))-len(before)==1,'batch is not one atomic evidence object')
        receipt=checked(c,result,ids,proof)
        gated_subject_movement(c,args)
        check(source(c)==text and c.ready()['revision']==args['expected_revision'],'review mutated definitions')
        # Valid first selection cannot survive an invalid middle selection.
        for invalid in ([],[ids[0],ids[0]],[ids[0],'not-a-current-edit',ids[1]],[None],['x'*257],ids*51):
            refused(c,{**args,'action_ids':invalid},'invalid batch identities')
        for invalid in ({'decision':'reject'},{'decision':'defer'},{'reason':''},{'reason':'x'*4097},{'unexpected':True}):
            refused(c,{**args,**invalid},'unsupported review decision/options')
        conflict=mutate(c,'comment.edit',{'text':'Conflicting current caller.'},offset=12)
        matching=c.call('verify',expected_revision=c.ready()['revision'])
        refused(c,body(c,ids,matching),'overwritten selected annotation')
        undo(c,conflict['action']);check(source(c)==text,'conflict inverse lost selected comments')
        unrelated=mutate(c,'comment.edit',{'text':'Independent ordinary note.'},offset=0)
        refused(c,body(c,ids,proof),'stale frozen proof after unrelated save')
        refused(c,{**args,'expected_revision':args['expected_revision']},'stale requested revision')
        historical=c.call('query',kind='review_receipt',receipt_id=receipt['receipt_id'])
        check(historical['receipt']==receipt and historical['is_current'] is False,'old evidence presented as current')
        matching=c.call('verify',expected_revision=c.ready()['revision']);result=c.call('review_batch',**body(c,ids,matching));checked(c,result,ids,matching)
        check('Independent ordinary note.' in source(c),'batch lost unrelated save')
        # Single review must share the same proof/selection rules.
        single=c.call('review',expected_revision=c.ready()['revision'],action_id=ids[0],decision='accept',reason='Shared matching control.',verification_id=matching['receipt_id'])
        check(single['decision']['action']=='accept_fact','single review regressed')
        for action in (unrelated,b,a):undo(c,action['action'])
        check(c.ready()['revision']==base and source(c)==original,'review workflow inverse differs')
    disk_route(parent)
    return dict(atomic_receipt=True,all_or_nothing=True,exact_subject=True,conflicting_refused=True,unrelated_preserved=True,fresh_readback=True,disk_owner_bound=True,no_legacy_fallback=True,concurrent_subject_refused=True,
        scope='Exact-source comment acceptance only, matching current single review; not proof of gameplay or arbitrary semantic interpretation.')


def disk_note(c,member,offset,text):
    row=c.call('inspect',member_id=member,source_offset=offset)
    return c.call('interpret',member_id=member,expected_revision=row['revision'],command_id='comment.edit',context=row['commands']['context'],parameters={'text':text},evidence={'reason':'Public ordinary annotation.','evidence_refs':[row['locator']['row_key']]})


def disk_route(parent):
    from tests.test_disk_set import fixture
    with tempfile.TemporaryDirectory() as folder:
        root=Path(tempfile.mkdtemp(prefix='restore_reviews_',dir=ROOT/'targets'));root.rmdir()
        _,root,paths,_=fixture(Path(folder),project_root=ROOT,target_name=root.name)
        try:
            c=type(parent)(parent.origin,dict(root=root,target=root.name,media_paths=paths,admission_member_id='main'));c.requests=parent.requests;c.call('state',migrate_current_definitions=True,media_paths=paths)
            base=c.ready()['revision'];before=c.call('export',revision=base)['package']
            a=disk_note(c,'main',0,'Main caller.');b=disk_note(c,'return_view',0,'Linked Main return.')
            overlay=disk_note(c,'overlay',0,'Independent same-address overlay.')
            ids=[a['action']['action_id'],b['action']['action_id']]
            proof=c.call('verify',expected_revision=c.ready()['revision']);check(proof['exact'] and proof['coverage']['complete'],'full disk proof is incomplete');args=body(c,ids,proof,member_id='main')
            result=c.call('review_batch',**args);receipt=checked(c,result,ids,proof,member='main')
            refused(c,{**args,'member_id':'overlay'},'wrong canonical owner')
            refused(c,{**args,'member_id':'return_view'},'review outside selected linked view')
            refused(c,{**args,'action_ids':[ids[0],overlay['action']['action_id'],ids[1]]},'mixed owner selections')
            for action,member in ((overlay,'overlay'),(b,'main'),(a,'main')):
                c.call('rollback',member_id=member,expected_revision=c.ready()['revision'],action_id=action['action']['action_id'])
            check(c.ready()['revision']==base and c.call('export',revision=base)['package']==before,'disk review changed source or inverse')
        finally:shutil.rmtree(root,ignore_errors=True)


def gated_subject_movement(c,args):
    """Normal request loaded its subject; a concurrent save completes before review."""
    from amiga_reversing.disasm import restoration_current
    entered=threading.Event();release=threading.Event();original=restoration_current._review
    def gated(*pos,**kw):
        if kw.get('batch'):
            entered.set()
            if not release.wait(60):raise AssertionError('review gate watchdog')
        return original(*pos,**kw)
    before=files(c)
    with ThreadPoolExecutor(max_workers=2) as pool,patch.object(restoration_current,'_review',gated):
        waiting=pool.submit(c.call,'review_batch',**args)
        try:
            check(entered.wait(30),'normal review never reached deterministic gate')
            save=pool.submit(mutate,c,'comment.edit',{'text':'Concurrent unrelated review note.'},offset=0).result(timeout=30)
            check(not release.is_set(),'foreground completion did not overlap gated review')
        finally:release.set()
        try:waiting.result(timeout=30)
        except OperationRefusal as exc:check('stale_revision' in str(exc),'concurrent review had no explicit stale-subject refusal')
        else:raise AssertionError('gated review certified a newer subject')
    check(files(c)==before and 'Concurrent unrelated review note.' in source(c),'stale review published or lost foreground edit')
    undo(c,save['action'])
