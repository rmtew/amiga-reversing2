"""Light routing checks reuse the record-binding behavior, not another solver."""
import json
from urllib.parse import urlencode

from amiga_reversing.disasm.manual_action_catalog import target_action_catalog
from amiga_reversing.disasm.restoration_client import RestorationClient
from tests.restore_workflow.cases import (
    OperationRefusal,
    check,
    prepare_record,
    source,
    undo,
)


def scoped_elements(session):
    before=source(session)
    setup=prepare_record(session)
    bound=source(session)
    target=next(c for c in target_action_catalog() if c['action_id']=='target.data_block.element.set')
    client=RestorationClient(session.origin)
    client.call(session.fixture['target'], 'state')  # Negotiate the normal HTTP contract before catalog GET.
    routes=[]
    for selection in ('row','range'):
        first=session.call('inspect',source_offset=28,row_kind='data')
        refs=[first['locator']['row_key']]
        if selection=='row':commands=first['commands']
        else:
            second=session.call('inspect',source_offset=32,row_kind='data')
            refs.append(second['locator']['row_key'])
            query=urlencode({'context':'range','locators':json.dumps([first['locator'],second['locator']])})
            commands=client._request('/api/projects/'+session.fixture['target']+'/commands?'+query)['data']
        candidates=[c for c in commands['commands'] if c.get('action')==target['action'] and c.get('enabled')]
        check(candidates,'no enabled '+selection+' route to the shared element reducer')
        command=candidates[0]
        result=session.complete(session.call('interpret',expected_revision=first['revision'],command_id=command['command_id'],
            context=command['target_context'],parameters={'kind':'raw'},evidence={
                'reason':'The actual selected record owner; same canonical reducer.',
                'evidence_refs':refs}))
        check('Pair_second(a0)' not in source(session),'scoped route did not retract the actual field operand')
        try:session.call('interpret',expected_revision=first['revision'],command_id=command['command_id'],
                context=command['target_context'],parameters={'kind':'raw'},evidence={
                    'reason':'Old source selection is stale.','evidence_refs':refs})
        except OperationRefusal:pass
        else:raise AssertionError('stale scoped route accepted')
        undo(session,result['action'])
        check(source(session)==bound,'scoped inverse changed unrelated source')
        routes.append(command['command_id'])
    for item in reversed(setup):undo(session,item['action'])
    check(source(session)==before,'shared route setup did not undo exactly')
    return {'same_reducer_actual_effect':True,'stale_scope_refused':True,'exact_inverse':True,'routes':routes}
