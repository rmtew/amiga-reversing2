"""Disk scope is witnessed independently of the shared raw range behavior."""
import copy
import json
import shutil
import tempfile
from pathlib import Path
from urllib.parse import urlencode

from amiga_reversing.disasm.restoration_client import RestorationClient,RestorationClientError
from amiga_reversing.disasm.source_package import validate_source_package
from tests.restore_workflow.fixture import ROOT,fresh_server
from tests.restore_workflow.cases import check,OperationRefusal
from tests.restore_workflow.record_ranges import request,selection,FIELDS,TYPES,RUNS

ASM=' SECTION code,code\n ORG $1000\n lea values(pc),a0\n move.w 2(a0),d0\n lea neighbour(pc),a1\n rts\nvalues:\n dc.w 1,2,3,4,5,6,7\nneighbour:\n dc.w 8,9\n'


def disk_record_ranges(parent):
    from amiga_reversing.disasm import c_backend
    from amiga_reversing.disasm.disk_codecs import digest
    from amiga_reversing.disasm.disk_set import compose_source_package
    from amiga_reversing.disasm.source_package_publish import publish_source_package
    from tests.test_disk_set import fixture,packages_for
    with tempfile.TemporaryDirectory() as folder:
        destination=Path(tempfile.mkdtemp(prefix='restore_disk_ranges_',dir=ROOT/'targets'));destination.rmdir()
        raw,_=c_backend.assemble_platform_source_text_with_c_backend('amiga-raw',ASM,project_root=ROOT)
        _,target,paths,manifest=fixture(Path(folder),project_root=ROOT,target_name=destination.name,
            main_data=raw,main_text=ASM,return_offset=14)
        try:
            view=next(m for m in manifest['members'] if m['id']=='return_view')
            view.update(kind='data',size=14,sha256=digest(raw[14:28]))
            view['context'].update(entrypoint=None,code_start_offset=None)
            manifest['relationships'][0]['size']=14
            package=compose_source_package(manifest,packages_for(target,manifest));publish_source_package(package,target)
            manifest['package_sha256']=package['sha256'];(target/'manifest.json').write_text(json.dumps(manifest))
            c=type(parent)(parent.origin,{'target':target.name,'root':target});c.requests=parent.requests
            c.call('state',migrate_current_definitions=True,media_paths=paths);base=c.ready()['revision']
            baseline=c.call('export',revision=base)['package'];files=validate_source_package(baseline)
            def main_text():
                package=c.call('export',revision=c.ready()['revision'])['package']
                current=validate_source_package(package)
                check(current['overlay.s']==files['overlay.s'] and current['palette.s']==files['palette.s'],'disk range mutated independent owner source')
                return current['main.s'].decode()
            def definitions(member='main'):
                return c.call('query',member_id=member,kind='definitions',path='policy/data_block_layouts')['items']
            def inverse(action):
                return c.call('rollback',member_id='return_view',expected_revision=c.ready()['revision'],action_id=action['action_id'])
            def change(command,params):
                args=request(c,0,14,command,params,member='return_view')
                saved=c.complete(c.call('interpret',**args),member_id='return_view');return saved,args
            created,args=change('range.data_block.layout.create',{'name':'diskRows','default_unit':'word'})
            owner=definitions()[0]
            check((owner['source_start'],owner['source_end'])==(14,28),'linked extent was not canonicalized exactly once')
            check(definitions('return_view')==definitions() and not definitions('overlay'),'linked state split or overlay received Main owner')
            owner_id=owner['layout_id']
            # Range contexts are canonical, but admission remains constrained to
            # the selected linked view and exact immutable owner revision.
            def catalog_reject(member,locators):
                client=RestorationClient(c.origin);client.call(target.name,'state')
                try:client._request('/api/projects/'+target.name+'/commands?'+urlencode({
                    'member_id':member,'context':'range','locators':json.dumps(locators)}))
                except RestorationClientError:pass
                else:raise AssertionError('wrong/stale/out-of-view disk catalog accepted')
            row=c.call('inspect',member_id='return_view',source_offset=0,row_kind='data')
            catalog_reject('overlay',[row['locator']])
            outside=c.call('inspect',member_id='main',source_offset=28,row_kind='data')
            catalog_reject('return_view',[outside['locator']])
            try:c.call('interpret',**{**args,'member_id':'overlay','expected_revision':c.ready()['revision']})
            except OperationRefusal:pass
            else:raise AssertionError('Main range context redirected to overlay')
            # Ordinary target setup uses the same canonical owner reducer.
            selected=c.call('inspect',member_id='return_view',source_offset=0,row_kind='data')
            array=c.complete(c.call('interpret',member_id='return_view',expected_revision=selected['revision'],
                command_id='target.data_block.element.set',context=selected['target_context'],parameters={
                    'layout_id':owner_id,'offset':0,'width':14,'kind':'array','array_count':7,'array_stride':2},
                evidence={'reason':'Exact primitive owner for independent disk range witnesses.','evidence_refs':[selected['locator']['row_key']]}),member_id='return_view')
            catalog_reject('return_view',[row['locator']])
            primitive=main_text()
            represented,_=change('range.data_block.element.represent',{'representation':'binary'})
            check('dc.b %00000000,%00000001' in main_text(),'disk representation absent from native source')
            inverse(represented['action']);check(main_text()==primitive,'disk representation inverse differs')
            removed,_=change('range.data_block.element.remove',{})
            check(not definitions()[0]['elements'],'disk element removal did not persist')
            inverse(removed['action']);check(main_text()==primitive,'disk element inverse differs')
            records,_=change('range.data_block.records.declare',dict(record_type='WordRow',record_size=2,record_count=7,record_stride=2,fields=FIELDS,field_presentation=True))
            check('WordRow_value' in main_text(),'disk record declaration absent from source')
            inverse(records['action']);check(main_text()==primitive,'disk record inverse differs')
            listed,_=change('range.data_block.record_list.declare',{'record_types':TYPES,'runs':RUNS})
            text=main_text();check('Pair_y(a0)' in text and 'Triple_b' in text,'disk list lost dependent native operand/fields')
            check([(e['offset'],e['width']) for e in definitions()[0]['elements']]==[(0,4),(4,6),(10,4)],'disk partition differs')
            with fresh_server() as (origin,_):
                fresh=type(c)(origin,c.fixture)
                check(fresh.call('export',revision=c.ready()['revision'])['package']==c.call('export',revision=c.ready()['revision'])['package'],'disk range source differs after fresh reopen')
                check(fresh.call('query',member_id='overlay',kind='definitions',path='policy/data_block_layouts')['items']==[],'overlay changed after reopen')
            proof=c.call('verify',expected_revision=c.ready()['revision'])
            check(proof['exact'] and proof['media_exact'] and proof['all_placement_coverage'],'frozen record disk rebuild is not exact')
            for action in (listed['action'],array['action'],created['action']):inverse(action)
            check(c.ready()['revision']==base and c.call('export',revision=base)['package']==baseline,'disk range inverse did not restore exact project/source')
            return dict(canonical_extent=True,all_five_routes=True,wrong_stale_and_view_refused=True,
                overlay_preserved=True,fresh_reopen=True,exact_inverse=True,media_exact=True,
                scope='Public synthetic disk only; normal disk range catalog and canonical owner reducer, not raw-route credit or game qualification.')
        finally:shutil.rmtree(target,ignore_errors=True)
