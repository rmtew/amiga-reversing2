"""Required behavior groups plus lightweight real entry/owner routing proof.

A legacy unit mapping is a safety net. It is never an effect witness. Aliases
can share a behavior group only with explicit membership and actual routing.
"""

def verdict(result,spec):
    rows=[]
    if not spec.get('groups'):raise ValueError('retained capability contract cannot be empty')
    if len({g['id'] for g in spec['groups']})!=len(spec['groups']):raise ValueError('duplicate retained capability')
    for group in spec['groups']:
        if group.get('disposition')=='excluded':
            if not group.get('reason','').strip():raise ValueError('exclusion requires a specific reason')
            rows.append({'id':group['id'],'status':'excluded','reason':group['reason']});continue
        case=next((c for c in result['cases'] if c['id']==group['case']),None)
        effect=result.get('implementation')=='current' and case is not None and case.get('correctness')=='pass'
        # A pinned test body must execute every declared assertion. Missing
        # values never become absence/unknown evidence by empty defaults.
        evidence=case.get('evidence',{}) if case else {}
        def value(path, evidence=evidence):
            obj=evidence
            for key in path.split('.'):
                if not isinstance(obj,dict) or key not in obj:return None
                obj=obj[key]
            return obj
        assertions={p:value(p) is True for p in group['assertions']}
        effect=effect and bool(assertions) and all(assertions.values())
        requests=case.get('requests',[]) if case else []
        routes={}
        if not group.get('commands'):raise ValueError('retained group requires real entry routes')
        for command in group['commands']:
            alias=group.get('operation_aliases',{}).get(command)
            if alias is not None and (not group['id'].startswith('operations:') or alias!=command):
                raise ValueError('a command alias still needs its own observed route')
            transport=group.get('command_transports',{}).get(command)
            if transport is not None and (command!='target.source_export' or transport!='GET source-export'):
                raise ValueError('unqualified frontend command transport')
            routes[command]=any(r.get('exit_code')==0 and r.get('phase')=='case' and (
                (alias is not None and r['operation']==alias and (alias not in {'interpret','interpret_batch','rollback'} or 'durable_seconds' in r)) or
                (command in r.get('dispatched_commands',[]) and 'durable_seconds' in r) or
                (transport is not None and r.get('normal_transport')==transport and command in r.get('transport_commands',[]))) for r in requests)
        missing=[k for k,v in routes.items() if not v]
        rows.append({'id':group['id'],'status':'pass' if effect and not missing else 'fail',
                     'effect_witness':effect,'assertions':assertions,'routes':routes,
                     'missing_routes':missing,'case':group['case']})
    return {'schema':'restore-retained-coverage-verdict-v1','status':'pass' if all(r['status']!='fail' for r in rows) else 'fail',
            'groups':rows,'scope':'Synthetic normal-workflow coverage only; not real-media pilot or old-path retirement.'}
