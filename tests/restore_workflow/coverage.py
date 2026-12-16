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
        effect=result.get('implementation') in ('current','append') and case is not None and case.get('correctness')=='pass'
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


def migration_preview(result,contract):
    """Read-only caller disposition, not authorization or another acceptance gate.

    Keep migration-only legacy effects distinct from replacement qualification.
    The main retained verdict remains authoritative for synthetic acceptance;
    no classification here excludes a capability or changes a default.
    """
    definitions=contract.get('retained_caller_dispositions')
    if not isinstance(definitions,list) or not definitions:
        raise ValueError('caller disposition inventory is required')
    rows=[];seen=set()
    for definition in definitions:
        identity=definition.get('id');kind=definition.get('disposition')
        if (not isinstance(identity,str) or not identity or identity in seen or
            kind not in {'supported','migration_only','user_review','specialist_only','required_unqualified'} or
            not definition.get('callers') or not definition.get('exit_condition')):
            raise ValueError('invalid or duplicate caller disposition')
        seen.add(identity)
        if kind in {'user_review','specialist_only','required_unqualified'}:
            if not definition.get('decision'):raise ValueError('user review needs a specific decision')
            proof=False
        else:
            case=next((c for c in result.get('cases',[]) if c['id']==definition.get('case')),None)
            assertions=definition.get('assertions',[])
            phase='migration_legacy' if kind=='migration_only' else 'case'
            proof=(result.get('implementation')=='current' and case is not None and
                case.get('correctness')=='pass' and bool(assertions) and
                all(case.get('evidence',{}).get(name) is True for name in assertions) and
                any(r.get('operation')==definition.get('operation') and r.get('exit_code')==0 and
                    r.get('phase')==phase for r in case.get('requests',[])))
        rows.append({'id':identity,'group':definition['group'],'disposition':kind,
                     'normal_route_proof':bool(proof),
                     'replacement_credit':False if kind!='supported' else bool(proof)})
    pending=[r['id'] for r in rows if r['disposition']=='user_review']
    unproved=[r['id'] for r in rows if r['disposition'] not in {'user_review','specialist_only'} and not r['normal_route_proof']]
    legacy=[r['id'] for r in rows if r['disposition']=='migration_only']
    blockers=['real_media_pilot_and_retirement_not_qualified','review_only_no_default_switch']
    if result.get('status')!='pass':blockers.append('synthetic_acceptance_not_green')
    if pending:blockers.append('specific_caller_decisions_pending')
    if unproved:blockers.append('normal_caller_proof_missing')
    if legacy:blockers.append('migration_only_exit_conditions_require_project_and_caller_review')
    return {'schema':'restore-migration-preview-v1','synthetic_acceptance':result.get('status','not_run'),
        'caller_dispositions':rows,'pending_decisions':pending,'unproved_callers':unproved,
        'specialist_only_callers':[r['id'] for r in rows if r['disposition']=='specialist_only'],
        'migration_only_callers':legacy,'ready_for_cutover':False,'default_switch_authorized':False,
        'blockers':blockers,
        'scope':'Read-only synthetic/caller preview. No private pilot, real saved-project migration, retirement or default authorization is inferred.'}
