"""Real selection writes and the frontend's actual source-export transport."""
import json
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode

from amiga_reversing.disasm.restoration_client import RestorationClient,RestorationClientError
from tests.restore_workflow.cases import check,source,undo,OperationRefusal,clean_reopen_agreement
from tests.restore_workflow.fixture import project_fixture,fresh_server

PRIMITIVES=('raw','named','byte','word','long','scalar_table','lookup_table')


def selected(c,offset,*,selection='row'):
    first=c.call('inspect',source_offset=offset,row_kind='data')
    refs=[first['locator']['row_key']]
    if selection=='row':return first,first['commands'],refs
    client=RestorationClient(c.origin);client.call(c.fixture['target'],'state')
    page=client._request('/api/projects/'+c.fixture['target']+'/commands?'+urlencode({
        'context':'range','locators':json.dumps([first['locator']])}))['data']
    return first,page,refs


def seed_primitives(parent):
    with tempfile.TemporaryDirectory() as folder:
        path=Path(folder)/'primitive.s'
        path.write_text(' SECTION code,code\n ORG $1000\n lea values(pc),a0\n move.w (a0),d0\n rts\nvalues:\n dc.b 1,2,3,4,5,6,7,8\n')
        with project_fixture(source_path=path) as f:
            c=type(parent)(parent.origin,f);c.requests=parent.requests
            c.call('state',migrate_current_definitions=True);before=source(c);base=c.ready()['revision'];routes=[]
            for selection in ('row','range'):
                for role in PRIMITIVES:
                    command=selection+'.seed.data.'+role
                    first,page,refs=selected(c,8,selection=selection)
                    chosen=next(r for r in page['commands'] if r['command_id']==command)
                    check(chosen.get('enabled'),'real primitive data route is disabled')
                    params={'name':'Scoped_'+role}
                    args={'command_id':command,'context':chosen['target_context'],'parameters':params,
                        'evidence':{'reason':'Exact public data selection and original PC-relative reader.', 'evidence_refs':refs}}
                    saved=c.complete(c.call('interpret',expected_revision=first['revision'],**args));c.ready()
                    current=c.call('query',kind='definitions',path='policy/seeded_entities')['items']
                    row=next(r for r in current if r['addr']==8)
                    expected_unit={'word':'word','long':'long','scalar_table':'word','lookup_table':'word'}.get(role,'byte')
                    check(row['unit']==expected_unit and row['end']==16,'scoped seed lost unit or selected half-open extent')
                    viewed=c.call('inspect',source_offset=8,row_kind='data')
                    check(viewed['source_definition_row']['accepted_source_definition']['kind']!='instruction','data seed admitted code')
                    text=source(c)
                    check('Scoped_'+role in text,'accepted name did not reach native source')
                    references=c.call('query',kind='references',symbol='Scoped_'+role)['items']
                    check(any(r['source_offset']==0 and r.get('target_offset')==8 for r in references),'real PC-relative consumer did not adopt the seed name')
                    directive={'byte':'dc.b','word':'dc.w','long':'dc.l'}[expected_unit]
                    check(directive in text.lower(),'native source lacks selected data width')
                    try:c.call('interpret',expected_revision=first['revision'],**args)
                    except OperationRefusal:pass
                    else:raise AssertionError('stale selected seed accepted')
                    clean_reopen_agreement(c)
                    undo(c,saved['action']);check(source(c)==before and c.ready()['revision']==base,'scoped seed inverse is not exact')
                    routes.append(command)
            return {'actual_native_units':True,'source_and_reopen':True,'stale_scope_refused':True,
                    'exact_inverse':True,'routes':routes,'scope':'Primitive classifications only; roles are authored assertions, not runtime meaning.'}


def export_transport(parent):
    from tests.restore_workflow.families import asset_fixture,asset_records
    from tests.restore_workflow.cases import mutate
    with asset_fixture(parent) as c:
        before=c.ready()['revision'];client=RestorationClient(c.origin);client.call(c.fixture['target'],'state')
        def fetch(revision):
            started=time.perf_counter()
            value=client._request('/api/projects/'+c.fixture['target']+'/source-export?'+urlencode({
                'assembler_profile':'vasm','binary_assets':'true','structure_macros':'false','revision':revision}))['data']
            c.requests.append({'operation':'source_export_transport','exit_code':0,'phase':'case',
                'seconds':time.perf_counter()-started,'transport_commands':['target.source_export'],
                'normal_transport':'GET source-export','result':value})
            return value
        actual=fetch(before);asset_records(actual)
        check(actual['package']==c.call('export',revision=before,binary_assets=True)['package'],'UI transport differs from ordinary pinned export')
        note=mutate(c,'comment.edit',{'text':'A newer foreground annotation must survive the frozen UI export.'},offset=0)
        check(fetch(before)['package']==actual['package'],'UI source endpoint followed newer HEAD')
        check(c.ready()['revision']==note['revision'],'read-only transport mutated accepted state')
        with fresh_server() as (other,work):
            fresh=RestorationClient(other);fresh.call(c.fixture['target'],'state')
            result=fresh._request('/api/projects/'+c.fixture['target']+'/source-export?'+urlencode({
                'assembler_profile':'vasm','binary_assets':'true','revision':before}))['data']
            check(result['package']==actual['package'],'fresh UI export lost source/asset identity')
        check(not any(work.values()),'UI export replayed or rediscovered source')
        undo(c,note['action']);check(c.ready()['revision']==before,'export setup did not undo exactly')
        return {'actual_transport_tree':True,'frozen_and_reopen':True,'read_only':True,'exact_inverse':True,
                'transport':'GET source-export','not_an_interpret_alias':True}
