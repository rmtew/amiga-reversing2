"""Attribution for the original live gate; never replacement acceptance credit.

Production bytes, traversals and the independent original oracle are unchanged.
The trace labels actual authenticated extents after the real decoder consumes
those bytes. It is not an authority, replay source or alternate reader.
"""
import collections
import json
import os
from pathlib import Path
from unittest.mock import patch

from amiga_reversing.tools.definition_append_store import AppendStore,Extent
from tests.restore_workflow.fixture import ROOT,fixture_backend,real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.working_session import working_session
from tests.restore_workflow.cases import ContractFailure


def test_original_live_workflow_extent_ownership_audit(record_property):
    roles={};headers={};calls=collections.Counter()
    value,node,primary=AppendStore.value,AppendStore.node,AppendStore.primary_header
    def token(store,ref):
        return (str(store.data.absolute()),ref.offset,ref.size,ref.digest.hex()) if isinstance(ref,Extent) else None
    def assign(store,ref,kind,key):
        if (t:=token(store,ref)) is not None:roles[t]=(kind,key)
    def label(key):
        parts=key.split('\x1f')
        return '\x1f'.join(parts[1:]) if len(parts)>1 else key
    def read_node(store,ref):
        result=node(store,ref)
        if (t:=token(store,ref)) is not None:
            roles[t]=('routing' if result[0]=='branch' else 'leaf',label(result[1].decode()))
        return result
    def read_header(store,key,ref):
        result=primary(store,key,ref);assign(store,ref,'primary_header',label(key))
        if (t:=token(store,ref)) is not None:headers[t]=result[0]
        if result[1] is not None:assign(store,result[1],'body',label(key))
        return result
    def read_value(store,key,ref,**kw):
        calls[label(key)]+=1
        result=value(store,key,ref,**kw)
        if (t:=token(store,ref)) is not None and t not in roles:roles[t]=('value',label(key))
        return result
    with fixture_backend('append-first'),real_server() as origin,patch.object(AppendStore,'node',read_node), \
         patch.object(AppendStore,'primary_header',read_header),patch.object(AppendStore,'value',read_value):
        try:
            evidence=working_session(Session(origin,{'root':ROOT/'targets'/'unused','target':'unused'}))
        except ContractFailure as error:evidence=error.evidence
    summaries=[]
    for sample in evidence['samples']:
        grouped=collections.defaultdict(lambda:collections.Counter());details=[]
        for phase,row in sample['diff_actual_work'].items():
            for path,record in row.get('object_read_set',{}).items():
                filename,suffix=path.rsplit('#',1);offset,size,digest,_=suffix.split(':',3)
                t=(filename,int(offset),int(size),digest);kind,key=roles.get(t,('UNATTRIBUTED',''))
                assert kind!='UNATTRIBUTED',(path,record)
                initial,recheck=record['initial_calls'],record['recheck_calls']
                # Cached immutable bytes are not independently reread or parsed.
                # The final fresh check remains separately charged and required.
                assert initial==1 and recheck==1 and record['parse_calls']<=1,(path,record)
                family=key.split('\x1f')[1] if '\x1f' in key else key
                group=grouped[kind+':'+family] if kind not in ('routing','leaf') else grouped[kind]
                group.update(hash_bytes=int(size)*(initial+recheck),parse_bytes=record['parse_bytes'],objects=1)
                details.append({'kind':kind,'key':key,'size':int(size),'hash_bytes':int(size)*(initial+recheck),
                    'parse_bytes':record['parse_bytes'],'header':headers.get(t)})
        observed={k:sum(v.get(k,0) for v in sample['diff_actual_work'].values())
            for k in ('object_hash_bytes','object_json_bytes_parsed','budget_index_hash_bytes','budget_index_parse_bytes')}
        assert sum(r['hash_bytes'] for r in details)==observed['object_hash_bytes']
        assert sum(r['parse_bytes'] for r in details)==observed['object_json_bytes_parsed']
        unexpected=[d for d in details if d['kind']=='body' and d['key'].startswith('r\x1faccepted_source_program\x1f')
                    and int(d['key'].rsplit(':',1)[1],16)>=18]
        assert not unexpected,unexpected
        assert not sample['failures'],sample['failures']
        if not sample['overlapping_control']:
            assert sample['discarded_work']==sample['retried_work']==0
            assert sample['foreground_completed_before_release']
        summaries.append({k:sample[k] for k in ('mode','unrelated_code','unrelated_types','unrelated_owners','overlapping_control')}|
            {'observed':observed,'groups':dict(grouped),'extents':details,
             'foreground_work':sample.get('foreground_work'),'batch_work':sample.get('batch_work')})
    # The original diagnostic is deliberately still red, not relabelled as a cap.
    assert evidence['failures']==[
        'raw scoped diff object_hash_bytes grows with unrelated state',
        'raw scoped diff object_json_bytes_parsed grows with unrelated state',
        'disk scoped diff object_hash_bytes grows with unrelated state',
        'disk scoped diff object_json_bytes_parsed grows with unrelated state']
    record={'scope':'Audit only; original live gate stays red. No timing/resource or integrated pass credit.',
        'original_failures':evidence['failures'],'samples':summaries}
    if folder:=os.environ.get('RESTORE_LIVE_AUDIT_RECEIPTS'):
        path=Path(folder);path.mkdir(exist_ok=True,parents=True)
        (path/'audit.json').write_text(json.dumps(record,indent=2)+'\n')
    record_property('live_work_audit',json.dumps(record))


def test_media_plan_and_retained_header_do_not_prove_current_owner_admission(tmp_path):
    """Falsify dropping the consumed roster by inferring membership from data.

    Deliberately retract only the authority's membership in a disposable fault
    root. No new writer/owner-removal endpoint or migration is being qualified.
    """
    import pytest
    from tests.restore_workflow.fixture import accepted_owner,fresh_server
    from tests.restore_workflow.persistent_session import fixture_case
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_backend('append-first'),fixture_case(tmp_path,True) as (fixture,route),real_server() as origin:
        fixture={**fixture,'media_paths':route['media_paths'],'admission_member_id':'main'}
        client=Session(origin,fixture)
        base=client.call('state',migrate_current_definitions=True,**route)['revision']
        assert client.call('inspect',source_offset=0,member_id='overlay')['canonical_owner']=='overlay'
        with accepted_owner(fixture,member_id='main') as current:
            prior=current.root_binding
            subject=current.store.get(current.tree,'@subject')
            assert 'overlay' in subject['owners']
            assert current.store.project.plan.members['overlay']['source'] is not None
            assert current.store.get(current.tree,'overlay\x1fheader') is not None
            changed={**subject,'owners':[n for n in subject['owners'] if n!='overlay']}
            pin=current.store.commit({'@subject':changed},expected=prior)
        with fresh_server() as (fresh,_):
            peer=Session(fresh,fixture)
            with pytest.raises(OperationRefusal,match='accepted canonical owner'):
                peer.call('inspect',expected_revision=pin.revision,source_offset=0,member_id='overlay')
        with accepted_owner(fixture,member_id='overlay',revision=prior) as held:
            assert held.manifest['header']['member']=='overlay' and held.revision==base
