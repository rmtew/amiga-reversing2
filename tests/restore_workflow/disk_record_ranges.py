from tests.restore_workflow.fixture import disk_session_fixture
"""Disk scope is witnessed independently of the shared raw range behavior."""
import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from urllib.parse import urlencode

from amiga_reversing.disasm.restoration_client import RestorationClient,RestorationClientError
from amiga_reversing.disasm.source_package import validate_source_package
from tests.restore_workflow.fixture import ROOT,fresh_server
from tests.restore_workflow.cases import check,OperationRefusal
from tests.restore_workflow.record_ranges import request,selection,TYPES,RUNS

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
        overlay_text=ASM.replace('1,2,3,4,5,6,7','101,102,103,104,105,106,107').replace('8,9','108,109')
        overlay,_=c_backend.assemble_platform_source_text_with_c_backend('amiga-raw',overlay_text,project_root=ROOT)
        _,target,paths,manifest=fixture(Path(folder),project_root=ROOT,target_name=destination.name,
            main_data=raw,main_text=ASM,return_offset=14,overlay_data=overlay,overlay_text=overlay_text)
        try:
            view=next(m for m in manifest['members'] if m['id']=='return_view')
            view.update(kind='data',size=14,sha256=digest(raw[14:28]))
            view['context'].update(entrypoint=None,code_start_offset=None)
            manifest['relationships'][0]['size']=14
            package=compose_source_package(manifest,packages_for(target,manifest));publish_source_package(package,target)
            manifest['package_sha256']=package['sha256'];(target/'manifest.json').write_text(json.dumps(manifest))
            c=type(parent)(parent.origin,disk_session_fixture(target,paths));c.requests=parent.requests
            c.call('state',migrate_current_definitions=True,media_paths=paths);base=c.ready()['revision']
            baseline=c.call('export',revision=base)['package'];files=validate_source_package(baseline)
            adjacent=None
            def main_text():
                package=c.call('export',revision=c.ready()['revision'])['package']
                current=validate_source_package(package)
                check(current['overlay.s']==files['overlay.s'] and current['palette.s']==files['palette.s'],'disk range mutated independent owner source')
                if adjacent is not None:
                    check(next(o for o in definitions() if o['layout_id']=='adjacent')==adjacent,'range edit changed adjacent Main owner')
                return current['main.s'].decode()
            def definitions(member='main'):
                return c.call('query',member_id=member,kind='definitions',path='policy/data_block_layouts')['items']
            def reopened():
                revision=c.ready()['revision'];expected=c.call('export',revision=revision)['package']
                layouts=definitions()
                with fresh_server() as (origin,work):
                    fresh=type(c)(origin,c.fixture)
                    check(fresh.call('export',revision=revision)['package']==expected,'disk range source differs after fresh reopen')
                    check(fresh.call('query',member_id='return_view',kind='definitions',path='policy/data_block_layouts')['items']==layouts,'linked owner definitions differ after reopen')
                    check(fresh.call('query',member_id='overlay',kind='definitions',path='policy/data_block_layouts')['items']==[],'overlay changed after reopen')
                check(not any(work.values()),'disk range reopen replayed or rediscovered code')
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
            def owned():return next(o for o in definitions() if o['layout_id']==owner_id)
            reopened()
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
            _,overlay_catalog=selection(c,14,28,member='overlay')
            check(any(a['command_id']=='range.data_block.layout.create' and a.get('enabled') for a in overlay_catalog['commands']),'independent overlay positive catalog control failed')
            outside=c.call('inspect',member_id='main',source_offset=28,row_kind='data')
            catalog_reject('return_view',[outside['locator']])
            outside_label=c.call('inspect',member_id='main',source_offset=28,row_kind='label')
            catalog_reject('return_view',[outside_label['locator']])
            escaped=request(c,28,32,'range.data_block.layout.create',{'name':'escape'},member='main')
            before_escape=c.ready()['revision']
            try:c.complete(c.call('interpret',**{**escaped,'member_id':'return_view'}),member_id='return_view')
            except OperationRefusal:pass
            else:raise AssertionError('direct range save escaped selected linked extent')
            check(c.ready()['revision']==before_escape,'out-of-view save changed project')
            try:c.call('interpret',**{**args,'member_id':'overlay','expected_revision':c.ready()['revision']})
            except OperationRefusal:pass
            else:raise AssertionError('Main range context redirected to overlay')
            neighbour=c.call('inspect',member_id='main',source_offset=28,row_kind='data')
            neighbour_save=c.complete(c.call('interpret',member_id='main',expected_revision=neighbour['revision'],
                command_id='target.data_block.layout.create',context=neighbour['target_context'],parameters={
                    'layout_id':'adjacent','hunk':0,'source_start':28,'source_end':32,'name':'adjacentWords','default_unit':'word'},
                evidence={'reason':'Independent adjacent Main owner.','evidence_refs':[neighbour['locator']['row_key']]}),member_id='main')
            adjacent=next(o for o in definitions() if o['layout_id']=='adjacent')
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
            reopened()
            inverse(represented['action']);check(main_text()==primitive,'disk representation inverse differs')
            removed,_=change('range.data_block.element.remove',{})
            check(not owned()['elements'],'disk element removal did not persist')
            main_text();reopened()
            inverse(removed['action']);check(main_text()==primitive,'disk element inverse differs')
            fields=[dict(name=name,type='WORD',offset=2*i,size=2) for i,name in enumerate(
                ('first','second','third','fourth','fifth','sixth','seventh'))]
            records,_=change('range.data_block.records.declare',dict(record_type='PanelRow',record_size=14,record_count=1,record_stride=14,fields=fields,field_presentation=True))
            record_source=main_text()
            check('PanelRow_second(a0)' in record_source,'disk record declaration did not resolve its real consumer')
            reopened()
            typed_removal,_=change('range.data_block.element.remove',{})
            check(not owned()['elements'] and 'PanelRow_second(a0)' not in main_text(),'typed owner removal retained its dependent operand')
            reopened()
            inverse(typed_removal['action']);check(main_text()==record_source,'typed removal inverse lost its dependent source')
            inverse(records['action']);check(main_text()==primitive,'disk record inverse differs')
            listed,_=change('range.data_block.record_list.declare',{'record_types':TYPES,'runs':RUNS})
            text=main_text();check('Pair_y(a0)' in text and 'Triple_b' in text,'disk list lost dependent native operand/fields')
            check([(e['offset'],e['width']) for e in owned()['elements']]==[(0,4),(4,6),(10,4)],'disk partition differs')
            reopened()
            proof=c.call('verify',expected_revision=c.ready()['revision'])
            check(proof['exact'] and proof['coverage']['complete'],'frozen record disk rebuild is not exact')
            check({k:v['sha256'] for k,v in proof['media'].items()}==
                  {k:hashlib.sha256(Path(v).read_bytes()).hexdigest() for k,v in paths.items()},'rebuilt media differs, including opaque tail')
            check(all(m['native_exact'] and m['vasm_exact'] for m in proof['members'].values()
                      if m['kind']=='independent_assembly'),'frozen owners did not assemble independently')
            for action in (listed['action'],array['action'],neighbour_save['action'],created['action']):inverse(action)
            check(c.ready()['revision']==base and c.call('export',revision=base)['package']==baseline,'disk range inverse did not restore exact project/source')
            # Labels are zero-width source points, not empty data ranges.
            # The shared bound must preserve this existing scoped operation.
            adjacent=None
            label=c.call('inspect',member_id='return_view',source_offset=0,row_kind='label')
            client=RestorationClient(c.origin);client.call(target.name,'state')
            label_catalog=client._request('/api/projects/'+target.name+'/commands?'+urlencode({
                'member_id':'return_view','context':'row','locator':json.dumps(label['locator'])}))['data']
            rename=next(a for a in label_catalog['commands'] if a['command_id']=='label.rename')
            check(rename.get('enabled'),'bounded label point catalog disabled')
            renamed=c.complete(c.call('interpret',member_id='return_view',expected_revision=label['revision'],
                command_id='label.rename',context=rename['target_context'],parameters={'name':'disk_values_renamed'},
                evidence={'reason':'Retain admitted zero-width label point semantics.','evidence_refs':[label['locator']['row_key']]}),member_id='return_view')
            check('disk_values_renamed' in main_text(),'point-scoped label rename lost native source effect')
            inverse(renamed['action'])
            check(c.ready()['revision']==base and c.call('export',revision=base)['package']==baseline,'point label inverse differs')
            # One lightweight route check covers the genuinely different
            # data-only canonical owner; the five effects above are shared.
            palette_args=request(c,0,4,'range.data_block.layout.create',{'name':'paletteRows','default_unit':'byte'},member='palette')
            palette_save=c.complete(c.call('interpret',**palette_args),member_id='palette')
            palette_owner=definitions('palette')[0]
            check((palette_owner['source_start'],palette_owner['source_end'])==(0,4) and not definitions(),'data-only range selected another canonical owner')
            with fresh_server() as (origin,work):
                fresh=type(c)(origin,c.fixture)
                check(fresh.call('query',member_id='palette',kind='definitions',path='policy/data_block_layouts')['items']==[palette_owner],'data-only range owner lost on reopen')
            check(not any(work.values()),'data-only catalog reopen replayed or discovered')
            c.call('rollback',member_id='palette',expected_revision=c.ready()['revision'],action_id=palette_save['action']['action_id'])
            check(c.ready()['revision']==base and c.call('export',revision=base)['package']==baseline,'data-only range inverse differs')
            return dict(canonical_extent=True,all_five_routes=True,wrong_stale_and_view_refused=True,
                overlay_preserved=True,fresh_reopen=True,exact_inverse=True,media_exact=True,data_only_route=True,label_point_preserved=True,typed_operand_add_and_retract=True,
                frozen_proof={'subject_revision':proof['subject_revision'],'source_package_sha256':proof['source_package_sha256'],
                    'coverage_complete':proof['coverage']['complete'],
                    'media_sha256':{k:v['sha256'] for k,v in proof['media'].items()},
                    'members':{k:{f:v.get(f) for f in ('kind','native_exact','vasm_exact','sha256')} for k,v in proof['members'].items()}},
                scope='Public synthetic disk only; normal disk range catalog and canonical owner reducer, not raw-route credit or game qualification.')
        finally:shutil.rmtree(target,ignore_errors=True)
