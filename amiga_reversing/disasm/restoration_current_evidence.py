"""Current-definition adapters for the shared bounded native CPU witness.

Portable contracts/review bindings are definitions; execution results are receipts.
No journal, analysis constructor, emitter, or generated source is an execution input.
"""
import json
import os

from .behaviour_validation import CONTRACT_PREFIX, BehaviourError, LoadedSource, digest

LOADED_SOURCE=LoadedSource(__file__)
PROFILE='native_cpu_v1'
REVIEWS='migrated_behaviour_contract_reviews'
REVIEW_PREFIX='predicate_reviews/'


def review_key(contract_id):
    return REVIEW_PREFIX+digest(contract_id)


def accepted_code(current):
    if getattr(current.store,'backend',None)=='append-first':
        from amiga_reversing.tools import definition_owned_program as owned
        # Execution's fetch allow-list is an explicit whole-owner obligation.
        # Consume canonical cell headers, not retired source DTOs or rendered text.
        return sorted((d['start'],d['start']+d['source_site_size'])
            for _,d in current.manifest['groups'][owned.GROUP]['chunks'].prefix_items('')
            if 'source_site_size' in d)
    return sorted((r['source_offset'],r['source_offset']+r['source_size'])
        for r in current._iter_rows('source_selections') if r['kind']=='instruction')


def review_binding(current,selected):
    from .mapped_execution import LOADED_SOURCE as execution_source
    return {'owner':{k:current.manifest['header'][k] for k in ('member','input','context','backend_sha256')},
        'contract_sha256':selected['contract_sha256'],'accepted_code_sha256':digest(accepted_code(current)),
        'runner_sha256':LOADED_SOURCE.require_current(),'execution_sha256':execution_source.require_current()}



def evaluation_profile(current,model):
    from . import mapped_execution, behaviour_validation, restoration_verification
    return digest(dict(execution_kind=PROFILE,context=current.manifest['header']['context'],model=model,
        runner=LOADED_SOURCE.require_current(),native_adapter=mapped_execution.LOADED_SOURCE.require_current(),
        checker=behaviour_validation.LOADED_SOURCE.require_current(),
        receipt_service=restoration_verification.LOADED_SOURCE.require_current()))


def predicates(summary):
    note=summary.get('note','')
    if not note.startswith(CONTRACT_PREFIX):return []
    value=json.loads(note[len(CONTRACT_PREFIX):])
    if not isinstance(value,dict) or 'contracts' in value and set(value)!={'contracts'}:
        raise ValueError('invalid bounded contract envelope')
    rows=value.get('contracts',[value])
    if not isinstance(rows,list) or not 1<=len(rows)<=8 or any(not isinstance(r,dict) for r in rows):
        raise ValueError('invalid bounded contract set')
    return rows


def migrate(document,target_id,directory):
    """One-time reviewed legacy definitions, not a new or replayed audit log."""
    summaries=document['policy'].get('function_summaries',[])
    if not any(predicates(s) for s in summaries):return document
    from amiga_reversing.tools.definition_checkpoint import seal

    from .behaviour_validation import canonical_contract
    from .decision_journal import read_decision_journal
    from .restoration_verification import load_receipt
    reviews=[]
    journal=read_decision_journal(directory)
    if not journal['valid']:raise ValueError('invalid behaviour review migration input')
    decisions={r.get('decision_id'):r for r in journal['records']}
    for summary in summaries:
        for predicate in predicates(summary):
            try:old=canonical_contract(target_id,predicate.get('contract_id'))
            except BehaviourError as error:
                if error.result['status']=='missing_prerequisite':continue
                raise
            if old['review_status']!='accepted':continue
            decision=decisions[old['decision_id']]
            proof=load_receipt(target_id,decision.get('verification_id'))
            if (proof.get('kind')!='verification' or proof.get('exact') is not True or
                    proof.get('original_sha256')!=document['input']['sha256'] or
                    proof.get('original_size')!=document['input']['size']):
                raise ValueError('reviewed contract migration requires matching original-byte proof')
            reviews.append({k:old[k] for k in ('contract_sha256','function_summary_id','action_id','decision_id')})
    return seal({**document,REVIEWS:reviews}) if reviews else document


def contract(current,contract_id):
    LOADED_SOURCE.require_current()
    if not isinstance(contract_id,str) or not 0<len(contract_id)<=128:
        raise ValueError('bounded contract_id required')
    matches=[]
    summaries=current.value('policy/function_summaries') if 'policy/function_summaries' in current.manifest['groups'] else []
    for summary in summaries:
        for predicate in predicates(summary):
            if predicate.get('contract_id')!=contract_id:continue
            if summary.get('hunk')!=0 or summary.get('callable_kind')!='direct' or predicate.get('entry_source')!=summary.get('entry_offset'):
                raise ValueError('contract differs from current direct source summary')
            identity=digest({'summary':summary,'selected_predicate':predicate})
            reviewed=[r for r in current.manifest['header'].get(REVIEWS,[]) if
                r['contract_sha256']==identity and r['function_summary_id']==summary['function_summary_id']]
            if len(reviewed)>1:raise ValueError('ambiguous current contract review')
            matches.append({'contract':predicate,'contract_sha256':identity,
                'function_summary_id':summary['function_summary_id'],
                'review_status':'accepted' if reviewed else 'unassessed',
                'authority':'current_definition_migrated_review' if reviewed else 'authored_current_definition',
                **(reviewed[0] if reviewed else {})})
    if len(matches)!=1:raise ValueError('one exact current function-summary contract required')
    selected=matches[0]
    key=review_key(contract_id)
    if key in current.manifest['groups']:
        review=current.value(key)
        accepted=(review.get('decision')=='accept' and review.get('binding')==review_binding(current,selected))
        selected.update(review_status='accepted' if accepted else 'unassessed',
            authority='current_bounded_predicate_review' if accepted else 'authored_current_definition',
            bounded_review=review)
    return selected


def execute(current,predicate,*,raw=None):
    """The existing generated CPU simulator owns all instruction semantics."""
    from .mapped_execution import MappedExecution, MappedExecutionFailure
    LOADED_SOURCE.require_current()
    allowed={'contract_id','execution_kind','entry_source','stop_source','instruction_budget','registers','expected_registers'}
    if set(predicate)-allowed or predicate.get('execution_kind')!=PROFILE:
        raise ValueError('unsupported current CPU contract/profile')
    start,stop,budget=(predicate.get(k) for k in ('entry_source','stop_source','instruction_budget'))
    if any(type(v) is not int for v in (start,stop,budget)) or not 1<=budget<=4096:
        raise ValueError('CPU contract requires exact source coordinates and 1..4096 steps')
    from .restoration_current import _instruction
    _instruction(current,start);_instruction(current,stop)
    code=accepted_code(current)
    base=current.manifest['header']['context']['load_address']
    raw=current.raw if raw is None else raw
    if len(raw)!=len(current.raw) or digest_bytes(raw)!=current.manifest['header']['input']['sha256']:
        raise ValueError('CPU input differs from authenticated original')
    end=base+len(raw);size=((end+4095)//4096+1)*4096
    if base<0 or size>1024*1024:raise ValueError('native CPU profile requires a source image below 1 MiB')
    registers=predicate.get('registers',{});expected=predicate.get('expected_registers',{})
    if not expected:raise ValueError('native predicate requires an explicit register observation')
    keys={k+str(i) for k in ('d','a') for i in range(8)}-{'a7'}
    for values in (registers,expected):
        if not isinstance(values,dict) or set(values)-keys or any(type(v) is not int or not 0<=v<2**32 for v in values.values()):
            raise ValueError('CPU registers require explicit 32-bit D0..D7/A0..A6 values')
    # Use the admitted decoder image, not the disk loader's independently
    # selectable DLL. Check its actual sealed bytes without changing the
    # project's mutable-source authority or skipping its ordinary checks.
    from . import c_backend
    from .sealed_native import admit
    dll=c_backend._platform_file_dll(c_backend.PROJECT_ROOT)
    identity=c_backend._require_loaded_native_identity(dll)
    fd=getattr(dll,'_amiga_image_fd',None)
    if identity['sha256']!=current.manifest['header']['backend_sha256'] or fd is None:
        raise ValueError('native CPU requires the admitted native execution image')
    pin=admit(dll,{'kind':'sealed_native_v1','sha256':identity['sha256'],'size':os.fstat(fd).st_size})
    machine=MappedExecution(size,native_dll=dll,executable_ranges=[(base+a,base+b) for a,b in code])
    machine.seed(base,raw)
    for i in range(8):machine.cpu.d[i]=machine.cpu.a[i]=0
    for name,value in registers.items():getattr(machine.cpu,name[0])[int(name[1])]=value
    machine.cpu.a[7]=size-4
    machine.seed(size-4,(base+stop).to_bytes(4,'big'));machine.allow_write(size-256,256)
    model={'initial_sr':int(machine.cpu.sr),'initial_registers':{k+str(i):int(getattr(machine.cpu,k)[i])
        for k in ('d','a') for i in range(8)},'source_base':base,'source_size':len(raw),
        'writable_stack_range':[size-256,size],'return_pc':base+stop,'instruction_budget':budget,
        'executed_backend_sha256':pin.descriptor['sha256'],'accepted_code_sha256':digest(code)}
    try:observed=machine.run(base+start,base+stop,budget)
    except MappedExecutionFailure as error:
        status=('unsupported' if error.failures and error.failures[0][-1]=='forbidden write' else
                'missing_prerequisite' if error.failures else
                'timeout_not_observed_within_bounds' if error.stop_reason==3 else 'unsupported')
        raise BehaviourError(status,'Bounded native CPU did not reach the declared stop',
            stop_pc=error.stop_pc,steps=error.steps,first_failure=error.failures[:1]) from error
    pin.check()
    values={k+str(i):int(getattr(machine.cpu,k)[i]) for k in ('d','a') for i in range(8)}
    LOADED_SOURCE.require_current()
    return {'profile':PROFILE,'entry_source':start,'stop_source':stop,'registers':values,'execution':observed,
            'predicate_matches':all(values[k]==v for k,v in expected.items()),'model':model,
            'limits':'Modeled zero register defaults, explicit initial overrides and isolated return stack; authenticated source reads and accepted instruction fetches only. No machine/IRQ/DMA or all-input equivalence.'}


def digest_bytes(value):
    import hashlib
    return hashlib.sha256(value).hexdigest()


def probe(current,target_id,subject,question,definition,scenario_path,verification,*,scenario_sha256):
    from . import restoration_verification as receipts
    if not isinstance(question,str) or not 0<len(question.strip())<=2000:
        raise ValueError('an explicit bounded probe question is required')
    if set(definition)!={'execution_kind','target_id','contract_id'} or definition['target_id']!=target_id:
        raise ValueError('native scenario requires exact target and contract identity')
    saved=receipts._verified_receipt(target_id,subject,verification,current=current)
    from .restoration_current import _verification_identity
    if saved.get('current_definition_identity')!=_verification_identity(current):
        raise ValueError('probe verification does not match the exact current owner')
    selected=contract(current,definition['contract_id'])
    from pathlib import Path
    try:result=execute(current,selected['contract'],raw=Path(saved['rebuilt_path']).read_bytes())
    except BehaviourError as error:
        return receipts._persist(target_id,{'kind':'probe','target_id':target_id,'subject_revision':subject,
            'status':'not_observed' if error.result['status']=='timeout_not_observed_within_bounds' else 'failed',
            'outcome':error.result,'scenario_sha256':scenario_sha256,
            'scenario':scenario_path.name,'scenario_authority':'captured_exact_definition_bytes',
            'verification_receipt_id':saved['receipt_id'],'conditions':{'profile':PROFILE}})
    return receipts._persist(target_id,{'kind':'probe','target_id':target_id,'subject_revision':subject,
        'question':question,'status':'observed','scenario':scenario_path.name,
        'scenario_sha256':scenario_sha256,'scenario_authority':'captured_exact_definition_bytes',
        'verification_receipt_id':saved['receipt_id'],'output_sha256':saved['output_sha256'],
        'contract_sha256':selected['contract_sha256'],'result':result,
        'conditions':{'profile':PROFILE,'backend_sha256':current.manifest['header']['backend_sha256']},
        'unknowns':['Native CPU observation with modeled inputs only; no machine, hardware or natural reachability proof.']})
