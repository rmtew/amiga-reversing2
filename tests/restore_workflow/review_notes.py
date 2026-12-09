"""Portable current notes reuse existing codecs and real normal requests."""
import json
import shutil
import tempfile
from pathlib import Path
from urllib.parse import urlencode

from amiga_reversing.disasm.restoration_client import RestorationClient
from tests.restore_workflow.fixture import ROOT,project_fixture,fresh_server
from tests.restore_workflow.cases import check,source,mutate,undo,OperationRefusal


def notes(c,member=None):
    return c.call('query',kind='review_notes',**({} if member is None else {'member_id':member}))['items']


def note(c,offset,command,parameters,*,member=None):
    routing={} if member is None else {'member_id':member}
    row=c.call('inspect',source_offset=offset,**routing)
    value=c.call('interpret',expected_revision=row['revision'],command_id=command,context=row['commands']['context'],
        parameters=parameters,evidence={'reason':'An authored observation bound to this exact source owner.','evidence_refs':[row['locator']['row_key']]},**routing)
    return c.complete(value,**routing)


def portable_review_notes(parent):
    with project_fixture() as f:
        c=type(parent)(parent.origin,f);c.requests=parent.requests
        c.call('state',migrate_current_definitions=True);base=c.ready()['revision'];before=source(c)
        added=note(c,0,'review_note.add',{'title':'Question','body':'Authored observation, not a source fact.','tracking':'needs_review'})
        first=notes(c)[0];nid=first['note_id']
        check(first['addr']==0 and first['binding']['input_sha256'] and first['basis_revision']==base,'note lost source/input/revision binding')
        check(first['review_item']['state']=='open' and not first['review_item']['review_blocker'],'needs-review semantics changed')
        check(source(c)==before,'review note leaked into rendered source')
        other=type(c)(c.origin,f);other.requests=c.requests
        comment=mutate(other,'comment.edit',{'text':'Independent foreground source comment.'},offset=22)
        after_comment=source(c)
        check(notes(c)[0]['revision_changed'] and notes(c)[0]['body']==first['body'],'unrelated edit erased or promoted old note')
        edited=note(c,0,'review_note.edit',{'note_id':nid,'body':'Revised observation','tracking':'note_only'})
        check(notes(c)[0]['review_item'] is None,'note-only still appears as open review item')
        sibling=note(other,22,'review_note.add',{'title':'Independent note','tracking':'note_only'})
        sibling_id=next(n['note_id'] for n in notes(c) if n['addr']==22)
        undo(c,edited['action'])
        check(next(n for n in notes(c) if n['note_id']==nid)['body']==first['body'] and any(n['note_id']==sibling_id for n in notes(c)),'selective inverse lost independent note')
        e=note(c,0,'review_note.edit',{'note_id':nid,'title':'B'})
        changed=note(other,0,'review_note.edit',{'note_id':nid,'title':'C'})
        try:undo(c,e['action'])
        except OperationRefusal:pass
        else:raise AssertionError('inverse overwrote another client note edit')
        undo(c,changed['action']);undo(c,e['action'])
        try:note(c,2,'review_note.clear',{'note_id':nid})
        except OperationRefusal:pass
        else:raise AssertionError('note ID redirected to a different source anchor')
        rows=[c.call('inspect',source_offset=o) for o in (0,2)]
        client=RestorationClient(c.origin);client.call(f['target'],'state')
        page=client._request('/api/projects/'+f['target']+'/commands?'+urlencode({'context':'range','locators':json.dumps([r['locator'] for r in rows])}))['data']
        cmd=next(a for a in page['commands'] if a['command_id']=='range.review_note.add')
        args=dict(expected_revision=rows[0]['revision'],command_id=cmd['command_id'],context=cmd['target_context'],parameters={'title':'Two instructions','tracking':'needs_review'},evidence={'reason':'An exact range, not one row.','evidence_refs':[r['locator']['row_key'] for r in rows]})
        ranged=c.complete(c.call('interpret',**args));rn=next(n for n in notes(c) if n['target_kind']=='range')
        check((rn['addr'],rn['end'])==(0,6),'range note silently became a row note')
        check(any(n['note_id']==rn['note_id'] for n in c.call('inspect',source_offset=2)['review_notes']),'range note not visible on second row')
        try:c.call('interpret',**args)
        except OperationRefusal:pass
        else:raise AssertionError('stale note context accepted')
        cleared=note(c,0,'review_note.clear',{'note_id':rn['note_id']})
        check(not any(n['note_id']==rn['note_id'] for n in notes(c)),'clear did not remove note')
        undo(c,cleared['action']);check(any(n['note_id']==rn['note_id'] for n in notes(c)),'clear inverse lost note')
        with fresh_server() as (origin,work):
            fresh=type(c)(origin,f)
            check(notes(fresh)==notes(c),'notes differ after fresh process reopen')
            check(source(fresh)==after_comment,'notes changed source after reopen')
        check(not any(work.values()),'note reopen replayed or discovered code')
        proof=c.call('verify',expected_revision=c.ready()['revision']);check(proof['exact'] and proof['framework_exact'],'notes broke exact rebuild')
        for action in (ranged['action'],sibling['action'],added['action']):undo(c,action)
        check(notes(c)==[] and source(c)==after_comment,'note inverses lost comment or left notes')
        undo(c,comment['action']);check(c.ready()['revision']==base and source(c)==before,'note workflow inverse not exact')
    disk_scope(parent)
    return dict(row_and_range=True,tracking_visible=True,source_unchanged=True,fresh_reopen=True,
                selective_inverse=True,conflicting_inverse_refused=True,disk_owner_scope=True)


def disk_scope(parent):
    from tests.test_disk_set import fixture
    with tempfile.TemporaryDirectory() as folder:
        target=Path(tempfile.mkdtemp(prefix='restore_notes_',dir=ROOT/'targets'));target.rmdir()
        _,target,paths,_=fixture(Path(folder),project_root=ROOT,target_name=target.name)
        try:
            c=type(parent)(parent.origin,{'target':target.name,'root':target});c.requests=parent.requests
            c.call('state',migrate_current_definitions=True,media_paths=paths);base=c.ready()['revision'];before=c.call('export',revision=base)['package']
            saved=note(c,0,'review_note.add',{'title':'Main return'},member='return_view')
            current=notes(c,'main')[0]
            check(current['addr']==2 and notes(c,'return_view')==notes(c,'main') and notes(c,'overlay')==[],'note split linked owner or leaked across overlay')
            try:note(c,2,'review_note.edit',{'note_id':current['note_id'],'body':'Wrong owner'},member='overlay')
            except OperationRefusal:pass
            else:raise AssertionError('Main note edited through overlay')
            overlay=note(c,2,'review_note.add',{'title':'Independent overlay'},member='overlay')
            c.call('rollback',member_id='return_view',expected_revision=c.ready()['revision'],action_id=saved['action']['action_id'])
            check(not notes(c,'main') and len(notes(c,'overlay'))==1,'Main inverse lost overlay note')
            with fresh_server() as (origin,work):
                fresh=type(c)(origin,c.fixture);check(notes(fresh,'overlay')==notes(c,'overlay'),'disk note lost on reopen')
            check(not any(work.values()),'disk note reopen replayed analysis')
            check(c.call('export',revision=c.ready()['revision'])['package']==before,'disk notes changed source/asset package')
            c.call('rollback',member_id='overlay',expected_revision=c.ready()['revision'],action_id=overlay['action']['action_id'])
            check(c.ready()['revision']==base,'disk note inverse not exact')
        finally:shutil.rmtree(target,ignore_errors=True)
