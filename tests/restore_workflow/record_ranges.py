"""Range codecs must reach real current owner composition, not legacy replay."""
import copy
import hashlib
import json
import tempfile
from pathlib import Path
from urllib.parse import urlencode

from amiga_reversing.disasm.restoration_client import RestorationClient
from tests.restore_workflow.cases import check,source,undo,mutate,clean_reopen_agreement,OperationRefusal
from tests.restore_workflow.fixture import project_fixture

FIELDS=[dict(name='value',type='WORD',offset=0,size=2)]
TYPES=[dict(name='Pair',size=4,fields=[dict(name='x',type='WORD',offset=0,size=2),dict(name='y',type='WORD',offset=2,size=2)]),
       dict(name='Triple',size=6,fields=[dict(name=n,type='WORD',offset=i*2,size=2) for i,n in enumerate(('a','b','c'))])]
RUNS=[dict(record_type='Pair',count=1),dict(record_type='Triple',count=1),dict(record_type='Pair',count=1)]


def selection(c,start,end,*,member=None):
    routing={} if member is None else {"member_id":member}
    rows=[];cursor=start
    while cursor<end:
        row=c.call('inspect',source_offset=cursor,row_kind='data',**routing);rows.append(row)
        bias=row.get('owner_source_offset',cursor)-cursor
        cursor=row['source_definition_row']['end_offset']-bias
    check(cursor==end,'selection must end on a real accepted source boundary')
    client=RestorationClient(c.origin);client.call(c.fixture['target'],'state')
    catalog=client._request('/api/projects/'+c.fixture['target']+'/commands?'+urlencode({
        'context':'range','locators':json.dumps([r['locator'] for r in rows]),**routing}))['data']
    return rows,catalog


def request(c,start,end,command,params,*,member=None):
    rows,page=selection(c,start,end,member=member)
    chosen=next(r for r in page['commands'] if r['command_id']==command)
    return dict(**({} if member is None else {'member_id':member}),expected_revision=rows[0]['revision'],command_id=command,context=chosen['target_context'],parameters=params,
        evidence={'reason':'Exact public record owner and independently addressed adjacent owner.',
                  'evidence_refs':[r['locator']['row_key'] for r in rows]})


def record_ranges(parent):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'records.s'
        path.write_text(' SECTION code,code\n ORG $1000\n lea values(pc),a0\n move.w 2(a0),d0\n lea neighbour(pc),a1\n rts\nvalues:\n dc.w 1,2,3,4,5,6,7\nneighbour:\n dc.w 8,9\n')
        with project_fixture(source_path=path) as f:
            c=type(parent)(parent.origin,f);c.requests=parent.requests
            c.call('state',migrate_current_definitions=True);original=source(c);base=c.ready()['revision'];actions=[]
            byte_proofs=[]
            def exact_bytes(kind):
                proof=c.call('verify',expected_revision=c.ready()['revision'])
                check(proof['exact'] and proof['framework_exact'] and
                      proof['original_sha256']==proof['output_sha256'],'selected source state did not rebuild exact original bytes')
                byte_proofs.append({'kind':kind,'exact':True,'framework_exact':True,
                    'original_sha256':proof['original_sha256'],'output_sha256':proof['output_sha256']})

            def change(start,end,command,params):
                args=request(c,start,end,command,params)
                saved=c.complete(c.call('interpret',**args));actions.append(saved['action']);return saved,args
            created,_=change(14,28,'range.data_block.layout.create',{'name':'values','default_unit':'word'})
            owner=c.call('query',kind='definitions',path='policy/data_block_layouts')['items'][0]
            check((owner['source_start'],owner['source_end'])==(14,28),'new owner extent differs from selected range')
            sibling=mutate(c,'target.data_block.layout.create',{'layout_id':'neighbour','hunk':0,'source_start':28,'source_end':32,'name':'neighbour','default_unit':'word'});actions.append(sibling['action'])
            def neighbour():return next(o for o in c.call('query',kind='definitions',path='policy/data_block_layouts')['items'] if o['layout_id']=='neighbour')
            adjacent=copy.deepcopy(neighbour())
            array=mutate(c,'target.data_block.element.set',{'layout_id':owner['layout_id'],'offset':0,'width':14,'kind':'array','array_count':7,'array_stride':2});actions.append(array['action'])
            primitive=source(c);primitive_revision=c.ready()['revision']
            for command,params in (
                ('range.data_block.element.represent',{'representation':'binary','layout_id':'neighbour'}),
                ('range.data_block.element.remove',{'width':18})):
                try:c.complete(c.call('interpret',**request(c,14,28,command,params)))
                except OperationRefusal:pass
                else:raise AssertionError('range escaped its exact owner/extent')
                check(c.ready()['revision']==primitive_revision and neighbour()==adjacent,'refusal mutated an owner')

            represented,args=change(14,28,'range.data_block.element.represent',{'representation':'binary'})
            check('dc.b %00000000,%00000001' in source(c),'range representation did not reach native source')
            exact_bytes('binary')
            try:c.call('interpret',**args)
            except OperationRefusal:pass
            else:raise AssertionError('stale range admitted')
            clean_reopen_agreement(c);undo(c,actions.pop());check(source(c)==primitive,'representation inverse changed source')
            removed,_=change(14,28,'range.data_block.element.remove',{})
            current=next(o for o in c.call('query',kind='definitions',path='policy/data_block_layouts')['items'] if o['layout_id']==owner['layout_id'])
            check(not current['elements'],'range removal retained the owned array')
            clean_reopen_agreement(c);undo(c,actions.pop());check(source(c)==primitive,'element inverse lost source')
            record=dict(record_type='WordRow',record_size=2,record_count=7,record_stride=2,fields=FIELDS,field_presentation=True)
            for bad in ({**record,'record_count':8},{**record,'record_stride':1}):
                try:c.complete(c.call('interpret',**request(c,14,28,'range.data_block.records.declare',bad)))
                except OperationRefusal:pass
                else:raise AssertionError('invalid record extent/stride accepted')
                check(c.ready()['revision']==primitive_revision,'refused record changed HEAD')
            change(14,28,'range.data_block.records.declare',record)
            current=next(o for o in c.call('query',kind='definitions',path='policy/data_block_layouts')['items'] if o['layout_id']==owner['layout_id'])
            element=current['elements'][0]
            check(element['array_count']==7 and element['array_stride']==2 and element['type_binding']['bound_type_id']=='WordRow','record type/shape lost')
            check('WordRow_value' in source(c) and '; value' in source(c),'record field presentation absent')
            exact_bytes('homogeneous')
            record_revision=c.ready()['revision']
            for command,params in (('range.data_block.element.remove',{}),
                                   ('range.data_block.element.represent',{'representation':'binary'})):
                try:c.complete(c.call('interpret',**request(c,14,16,command,params)))
                except OperationRefusal:pass
                else:raise AssertionError('partial selection changed a larger record element')
                check(c.ready()['revision']==record_revision,'partial element refusal changed HEAD')

            check(neighbour()==adjacent,'record declaration changed adjacent owner')
            clean_reopen_agreement(c);undo(c,actions.pop());check(source(c)==primitive,'record inverse differs')
            change(14,28,'range.data_block.record_list.declare',{'record_types':TYPES,'runs':RUNS})
            current=next(o for o in c.call('query',kind='definitions',path='policy/data_block_layouts')['items'] if o['layout_id']==owner['layout_id'])
            check([(e['offset'],e['width'],e['type_binding']['bound_type_id']) for e in current['elements']]==[(0,4,'Pair'),(4,6,'Triple'),(10,4,'Pair')],'list partition/type identity differs')
            text=source(c);check('Pair_y(a0)' in text and 'Triple_b' in text,'list did not change actual native consumer and declarations')
            exact_bytes('heterogeneous')
            check(neighbour()==adjacent,'list changed adjacent owner')
            list_revision=c.ready()['revision']
            changed_types=copy.deepcopy(TYPES);changed_types[0]['fields'][0]['name']='different'
            for start,end,params in (
                (14,18,{'record_types':TYPES,'runs':[RUNS[0]]}),
                (14,28,{'record_types':TYPES,'runs':[RUNS[0]]}),
                (14,28,{'record_types':changed_types,'runs':RUNS})):
                try:c.complete(c.call('interpret',**request(c,start,end,'range.data_block.record_list.declare',params)))
                except OperationRefusal:pass
                else:raise AssertionError('partial/underfilled/type-conflicting list admitted')
                check(c.ready()['revision']==list_revision and neighbour()==adjacent,'bad partition changed saved state')

            clean_reopen_agreement(c)
            for action in reversed(actions):undo(c,action)
            check(source(c)==original and c.ready()['revision']==base,'range workflow inverse is not exact')
            # A new owner plus dependent type is one original range request,
            # not a fabricated intermediate catalog or two durable saves.
            initial,_=change(14,28,'range.data_block.layout.create',{'name':'initialRows','default_unit':'word','record':record})
            check('WordRow_value' in source(c),'initial record lost dependent declaration')
            clean_reopen_agreement(c);undo(c,initial['action'])
            check(source(c)==original and c.ready()['revision']==base,'initial compound inverse is not exact')
            return dict(exact_extent_and_partition=True,native_source_effects=True,adjacent_owner_preserved=True,
                        reopen_and_inverse=True,invalid_admission_refused=True,
                        changed_state_byte_proofs=byte_proofs,
                        fixture_source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                        fixture_payload_sha256=hashlib.sha256(f['raw']).hexdigest(),
                        scope='Raw-member range catalog. Disk range catalog remains explicitly unsupported; no disk-route credit. Whole accepted-CFG reconciliation remains visible.')
