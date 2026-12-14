"""Compare the normal writer's final byte check with its HEAD replacement.

An external process retains a writable mapping opened while a *new disposable*
component is staged. No chmod, original/tool mutation or writer change is used.
This characterizes the existing guarantee; it does not approve weaker custody.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import fresh_server, project_fixture, real_server
from tests.restore_workflow.run import Session


ACTOR = r'''
import json,mmap,os,sys
with open(sys.argv[1], 'r+b') as f:
    m=mmap.mmap(f.fileno(),0)
    offset=m.find(b'Custody_marker_A')+len(b'Custody_marker_')
    assert offset >= len(b'Custody_marker_')
    print(json.dumps({'inode':os.fstat(f.fileno()).st_ino,
                      'size':len(m),'opened_mode':oct(os.fstat(f.fileno()).st_mode & 0o777)}),flush=True)
    for line in sys.stdin:
        command=line.strip()
        if command=='quit':break
        assert command in ('mutate','restore')
        m[offset]=ord('B' if command=='mutate' else 'A')
        m.flush();os.fsync(f.fileno())
        print(json.dumps({'inode':os.fstat(f.fileno()).st_ino,'size':len(m),
                          'mode':oct(os.fstat(f.fileno()).st_mode & 0o777),
                          'byte':chr(m[offset])}),flush=True)
    m.close()
'''


@pytest.mark.parametrize('stage',['intact','before_check','at_replace'])
def test_normal_component_custody_interval(tmp_path,monkeypatch,record_property,stage):
    from amiga_reversing.tools import definition_resources as resources
    from tests.test_restore_caller_session import normal_current
    actor=None;events=[];checks=[];mapped=[];refusals={}
    fsync=os.fsync;replace=os.replace;check=resources.before_publish
    with project_fixture() as fixture,real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True)['revision']
        before=c.call('inspect',source_offset=0,expected_revision=base)
        held=normal_current(fixture);held_document=held.document()
        head=fixture['root']/'.restore-current'/'HEAD'
        old_head=head.read_bytes()

        def command(name):
            actor.stdin.write(name+'\n');actor.stdin.flush()
            result=json.loads(actor.stdout.readline());events.append(result)
            assert result['inode']==mapped[0]['inode'] and result['size']==mapped[0]['size']
            assert result['mode']=='0o400', 'test must not change component permissions'
            return result

        def staging_sync(fd):
            nonlocal actor
            # Observe only a flushed, not-yet-renamed component in this fixture.
            path=Path(os.readlink('/proc/self/fd/'+str(fd)))
            if (actor is None and path.name.startswith('.pending-') and path.parent.name=='objects'
                    and fixture['root'] in path.parents and b'Custody_marker_A' in path.read_bytes()):
                actor=subprocess.Popen([sys.executable,'-u','-c',ACTOR,str(path)],
                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
                mapped.append(json.loads(actor.stdout.readline()))
                assert mapped[0]['opened_mode']=='0o600'
            return fsync(fd)

        def final_check():
            if actor is not None and stage=='before_check' and not events:command('mutate')
            result=check()
            if actor is not None:checks.append('completed')
            return result

        def head_replace(src,dst,*a,**kw):
            if Path(dst)==head and actor is not None and not events and stage=='at_replace':
                assert checks, 'mutation must follow actual final component validation'
                command('mutate')
            return replace(src,dst,*a,**kw)

        monkeypatch.setattr(os,'fsync',staging_sync)
        monkeypatch.setattr(resources,'before_publish',final_check)
        monkeypatch.setattr(os,'replace',head_replace)
        try:
            def save():
                return c.complete(c.call('interpret',expected_revision=base,command_id='comment.edit',
                    context=before['commands']['context'],parameters={'text':'Custody_marker_A'},
                    evidence={'reason':'Disposable component custody control.',
                              'evidence_refs':[before['locator']['row_key']]}))
            if stage=='before_check':
                with pytest.raises(OperationRefusal) as refusal:save()
                refusals['save']=str(refusal.value)
                assert refusals['save']=='interpret: consumed input changed during operation'
                assert head.read_bytes()==old_head
                revision=base;accepted=False
            else:
                saved=save();revision=saved['revision'];accepted=True
                assert revision!=base and head.read_bytes()!=old_head
            assert actor is not None, 'must reach actual newly written normal component'
            # A held immutable old generation is unaffected by this new child.
            assert held.revision==base and held.document()==held_document
            current_refused=stage=='at_replace'
            if current_refused:
                with pytest.raises(OperationRefusal) as refusal:c.call('inspect',source_offset=0,expected_revision=revision)
                refusals['warm']=str(refusal.value)
                assert refusals['warm']=='inspect: component bytes do not match identity'
            else:
                view=c.call('inspect',source_offset=0,expected_revision=revision)
                assert ('Custody_marker_A' in str(view))==accepted
            # A new server process has no warm parsed-object state.
            with fresh_server() as (cold_origin,_):
                cold=Session(cold_origin,fixture)
                if current_refused:
                    with pytest.raises(OperationRefusal) as refusal:cold.call('inspect',source_offset=0,expected_revision=revision)
                    refusals['cold']=str(refusal.value)
                    assert refusals['cold']==refusals['warm']
                else:
                    view=cold.call('inspect',source_offset=0,expected_revision=revision)
                    assert ('Custody_marker_A' in str(view))==accepted
            evidence={'stage':stage,'published':accepted,'warm_refused':current_refused,
                      'cold_refused':current_refused,'held_old_exact':True,
                      'mapping':mapped[0],'events':list(events),'final_checks':len(checks),'refusals':refusals}
            if events:command('restore')
            if accepted:
                assert 'Custody_marker_A' in str(c.call('inspect',source_offset=0,expected_revision=revision))
                undone=c.complete(c.call('rollback',expected_revision=revision,action_id=saved['action']['action_id']))
                assert undone['revision']==base
                assert c.call('inspect',source_offset=0,expected_revision=base)==before
            evidence['restored_current_and_exact_inverse']=accepted
            evidence['head_unchanged_on_refusal']=not accepted
            record_property('custody',json.dumps(evidence));print(json.dumps(evidence))
        finally:
            if actor is not None:
                if events and events[-1]['byte']=='B':command('restore')
                actor.stdin.write('quit\n');actor.stdin.flush()
                actor.communicate(timeout=10)
                assert actor.returncode==0
