"""Explicit acceptance of one evaluated model/context, never self-acceptance.

Current definitions retain a selected conditional fact in one cold component.
Receipts are immutable supporting evidence, not a replayed authority or log.
"""
from .behaviour_validation import LoadedSource
from . import restoration_current_evidence as evidence
from . import restoration_verification as receipts

LOADED_SOURCE=LoadedSource(__file__)


def review(current,target,body):
    from amiga_reversing.tools import definition_components as cc
    LOADED_SOURCE.require_current()
    allowed={'operation','expected_revision','review_scope','action_id','decision','reason',
             'verification_id','evaluation_id'}
    if set(body)-allowed or body.get('review_scope')!='bounded_predicate':
        raise ValueError('unsupported bounded predicate review options')
    if body.get('expected_revision')!=current.revision:raise ValueError('stale_revision: refresh predicate review')
    selector=body.get('action_id');reason=body.get('reason');decision=body.get('decision')
    if not isinstance(selector,str) or not selector.startswith('predicate:'):
        raise ValueError('bounded review requires predicate:<contract_id> selector')
    if not isinstance(reason,str) or not reason.strip() or len(reason)>4096:
        raise ValueError('bounded review requires an explicit reason')
    if decision not in {'accept','defer','reject'}:raise ValueError('unsupported bounded review decision')
    with cc.object_access(current.store.root) as objects:
        selected=evidence.contract(current,selector.removeprefix('predicate:'))
        if selected['contract'].get('execution_kind')!=evidence.PROFILE:
            raise ValueError('bounded review currently qualifies native_cpu_v1 only')
        binding=evidence.review_binding(current,selected)
        key=evidence.review_key(selected['contract']['contract_id'])
        row={'schema':'restore-bounded-predicate-review-v1','binding':binding,
             'decision':decision,'reason':reason,'scope':'bounded_predicate'}
        if decision=='accept':
            evaluated=receipts.load_receipt(target,body.get('evaluation_id'))
            if (evaluated.get('kind')!='behaviour_verification' or
                evaluated.get('evaluation_outcome',{}).get('status')!='pass' or
                evaluated.get('contract',{}).get('contract_sha256')!=selected['contract_sha256'] or
                evaluated.get('identities',{}).get('original')!=current.manifest['header']['input']['sha256'] or
                evaluated.get('identities',{}).get('backend')!=current.manifest['header']['backend_sha256'] or
                evaluated.get('result',{}).get('model',{}).get('accepted_code_sha256')!=binding['accepted_code_sha256'] or
                evaluated.get('result',{}).get('predicate_matches') is not True or
                evaluated.get('identities',{}).get('profile')!=evidence.evaluation_profile(current,evaluated.get('result',{}).get('model',{}))):
                raise ValueError('bounded review requires a positive matching persisted evaluation')
            from amiga_reversing.tools.definition_root_selection import receipt_selection
            prior=current.store.open_current(current.original,revision=receipt_selection(
                current.store,evaluated['subject_revision'],evaluated.get('definition_root_pin')))
            old=evidence.contract(prior,selected['contract']['contract_id'])
            if evidence.review_binding(prior,old)!=binding:
                raise ValueError('stale evaluation model/source binding')
            proof=receipts.load_receipt(target,body.get('verification_id'))
            verified=current.store.open_current(current.original,revision=receipt_selection(
                current.store,proof['subject_revision'],proof.get('definition_root_pin')))
            proof=receipts._verified_receipt(target,proof['subject_revision'],proof,current=verified)
            from .restoration_current import _verification_identity
            if (proof.get('current_definition_identity')!=_verification_identity(current) or
                proof.get('original_sha256')!=current.manifest['header']['input']['sha256']):
                raise ValueError('wrong owner/input exact verification for bounded review')
            if evidence.review_binding(verified,evidence.contract(verified,selected['contract']['contract_id']))!=binding:
                raise ValueError('verification does not cover the selected predicate/source context')
            row.update(evaluation_id=evaluated['receipt_id'],verification_id=proof['receipt_id'],
                       model_sha256=evidence.digest(evaluated['result']['model']))
        elif key not in current.manifest['groups']:
            raise ValueError('no authored bounded review to withdraw')
        if getattr(current.store,'backend',None)=='append-first':
            before=current.value(key) if key in current.manifest['groups'] else None
            saved=current.update_review_fact(key,'$',before,row)
        else:
            expected={k:current.manifest['groups'].get(k) for k in (
                key,'policy/function_summaries','source_selections')}
            group=cc._group(current.store.root,['predicate_reviews',key.split('/')[1]],row)
            update=cc.ScopedComponentUpdate(current,{key:group},expected,objects=objects)
            saved=update.commit()
    return {'revision':saved.revision,'subject_revision':saved.revision,
            'authority':'current_definitions_review_v1','decision':row,
            'review_definitions_changed':True,'source_definitions_changed':False,
            'scope':'Only this explicit predicate/model/source binding; not whole-function or all-input semantics.'}
