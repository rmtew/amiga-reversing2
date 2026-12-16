"""Read-only instrumentation for the existing single normal publication route.

No replacement verifier/writer. AST instrumentation records the actual staged
comparison once, before its unchanged equality/refusal; it does not rederive a
binding merely to explain a failure. No benchmark or codec selection here.
"""
import ast
import contextlib
import functools
import inspect
import json
import os
import stat
import textwrap
import threading
from unittest.mock import patch


def describe(value):
    result={'type':type(value).__name__}
    if value is None or type(value) in (str,int,bool):result['value']=value
    elif type(value).__name__=='_ProofOwnerReference':
        owner=value._owner
        result.update(owner_type=type(owner).__name__,owner_id=id(owner))
        if isinstance(owner,dict):result['keys']=[str(k) for k in list(owner)[:12]]
    else:result['repr']=repr(value)[:200]
    return result


def first_difference(left,right,path=()):
    if left==right:return None
    if isinstance(left,tuple) and isinstance(right,tuple):
        if len(left)==2 and left[0]=='dict' and right[0]=='dict':
            a,b=dict(left[1]),dict(right[1])
            for key in sorted(a.keys()|b.keys(),key=repr):
                if key not in a or key not in b:
                    return {'path':[*path,'dict',repr(key)],'left':describe(a.get(key)),'right':describe(b.get(key))}
                diff=first_difference(a[key],b[key],(*path,'dict',repr(key)))
                if diff:return diff
        for n,(a,b) in enumerate(zip(left,right)):
            diff=first_difference(a,b,(*path,n))
            if diff:return diff
        if len(left)!=len(right):return {'path':list(path),'left_length':len(left),'right_length':len(right)}
    result={'path':list(path),'left':describe(left),'right':describe(right)}
    if type(left).__name__==type(right).__name__=='_ProofOwnerReference':
        result['owner_values_equal']=left._owner==right._owner
        result['owner_same_object']=left._owner is right._owner
    return result


class BoundaryTrace:
    def __init__(self):
        self.local=threading.local();self.lock=threading.Lock();self.rows={};self.first_mismatch=None;self.comparisons=[];self.unsupported=[];self.logical_mismatches=[];self.access_changes=[]
    def stack(self):return getattr(self.local,'stack',())
    def add(self,key,value):
        phase=self.stack()[-1] if self.stack() else 'request'
        label=('locked:' if getattr(self.local,'locked',False) else 'unlocked:')+phase
        with self.lock:
            row=self.rows.setdefault(label,{})
            row[key]=row.get(key,0)+value
    @contextlib.contextmanager
    def phase(self,name):
        before=self.stack();self.local.stack=(*before,name)
        self.add('calls',1)
        try:yield
        finally:self.local.stack=before
    def capture(self,actual,staged):
        diff=first_difference(staged,actual)
        self.comparisons.append({'locked':getattr(self.local,'locked',False),'equal':diff is None})
        if diff and self.first_mismatch is None:self.first_mismatch=diff
    def capture_logical(self,key,proof):
        if proof is not None and proof.logical is not None:
            diff=first_difference(proof.logical[0],key)
            if diff and len(self.logical_mismatches)<4:
                self.logical_mismatches.append({'locked':getattr(self.local,'locked',False),'first_difference':diff})

    def callers(self):
        frames=[];f=inspect.currentframe().f_back
        while f is not None and len(frames)<12:
            if f.f_code.co_filename!=__file__:
                frames.append({'file':os.path.basename(f.f_code.co_filename),'function':f.f_code.co_name,'line':f.f_lineno})
            f=f.f_back
        return frames
    @contextlib.contextmanager
    def installed(self):
        from amiga_reversing.tools import definition_components as cc,definition_project_index as index,definition_group_index as groups,definition_resources as resources
        from amiga_reversing.tools.definition_revisions import RevisionStore
        from amiga_reversing.tools.definition_projects import ProjectOwnerStore
        from amiga_reversing.disasm import restoration_current_semantics as sem
        with contextlib.ExitStack() as stack:
            def span(obj,name,label):
                real=getattr(obj,name)
                @functools.wraps(real)
                def wrapped(*args,**kw):
                    with self.phase(label):return real(*args,**kw)
                stack.enter_context(patch.object(obj,name,wrapped))
            for obj,name,label in ((sem,'_save','worker'),(cc.ScopedComponentUpdate,'stage','stage'),
                    (cc.ScopedComponentUpdate,'_checked_changes','logical_check'),(cc.ScopedComponentUpdate,'_derive_changes','derive'),
                    (cc._PublicationProof,'binding','participant_binding'),(cc.ObjectAccess,'require_changes','ownership_check'),
                    (cc.ObjectAccess,'bind_publication','byte_binding'),(cc,'_persist_manifest','persist_root'),
                    (cc,'_prepare_root_selection','archive_prepare'),(cc,'_publish','publish'),
                    (cc.CurrentDefinitions,'__init__','open_current'),(ProjectOwnerStore,'prepare_component_head','project_prepare'),
                    (resources,'before_publish','final_auth'),(groups,'logical_identity','logical_family')):
                span(obj,name,label)
            original_add=cc.ObjectAccess.add
            def access_add(access,*args,**kwargs):
                old=(access.consumed._version,access.written._version)
                result=original_add(access,*args,**kwargs)
                new=(access.consumed._version,access.written._version)
                if old!=new and len(self.access_changes)<20 and self.stack() and self.stack()[-1] in ('participant_binding','persist_root'):
                    self.access_changes.append({'phase':self.stack()[-1],'before':old,'after':new,'callers':self.callers()})
                return result
            stack.enter_context(patch.object(cc.ObjectAccess,'add',access_add))
            # Record the original reuse comparison without a second binding call.
            source=textwrap.dedent(inspect.getsource(cc.ScopedComponentUpdate._checked_changes))
            tree=ast.parse(source);fn=tree.body[0]
            fn.body.insert(1,ast.parse('__boundary_trace_logical(key,proof)').body[0])
            namespace=dict(cc.__dict__);namespace['__boundary_trace_logical']=self.capture_logical
            exec(compile(ast.fix_missing_locations(tree),'<unchanged-logical-check-with-observer>','exec'),namespace)
            stack.enter_context(patch.object(cc.ScopedComponentUpdate,'_checked_changes',namespace['_checked_changes']))
            original_lock=RevisionStore._lock
            @contextlib.contextmanager
            def locked(store,*,exclusive):
                with original_lock(store,exclusive=exclusive):
                    prior=getattr(self.local,'locked',False);self.local.locked=exclusive or prior
                    try:yield
                    finally:self.local.locked=prior
            stack.enter_context(patch.object(RevisionStore,'_lock',locked))
            node=index._node
            def counted_node(*args,**kwargs):self.add('index_lookups',1);return node(*args,**kwargs)
            stack.enter_context(patch.object(index,'_node',counted_node))
            digest=resources.content_hash
            def hashed(raw,path=None,**kw):
                self.add('hash_bytes:'+kw.get('category','definition'),len(raw))
                return digest(raw,path,**kw)
            stack.enter_context(patch.object(resources,'content_hash',hashed))
            parse=resources.parse_object
            def parsed(raw):self.add('json_parsed_bytes',len(raw));return parse(raw)
            stack.enter_context(patch.object(resources,'parse_object',parsed))
            canonical=cc.dc.canonical
            def serialized(value):
                raw=canonical(value);self.add('serialized_bytes',len(raw))
                if self.stack() and self.stack()[-1]=='logical_family' and getattr(self.local,'locked',False):
                    row=self.rows['locked:logical_family']
                    row.setdefault('first_callers',self.callers())
                return raw
            stack.enter_context(patch.object(cc.dc,'canonical',serialized))
            fsync=os.fsync
            def synced(fd):self.add('directory_syncs' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file_syncs',1);return fsync(fd)
            stack.enter_context(patch.object(os,'fsync',synced))
            identity=cc._publication_identity
            def typed(value):
                try:return identity(value)
                except TypeError:
                    self.unsupported.append(describe(value));raise
            stack.enter_context(patch.object(cc,'_publication_identity',typed))
            # Add only the observer call. Preserve every original statement,
            # including candidate-only seal verification and actual rejection.
            source=textwrap.dedent(inspect.getsource(cc._PublicationProof.check_stage))
            tree=ast.parse(source);fn=tree.body[0]
            at=next(n for n,statement in enumerate(fn.body) if isinstance(statement,ast.If) and
                isinstance(statement.test,ast.Compare) and isinstance(statement.test.left,ast.Name) and statement.test.left.id=='actual')
            fn.body.insert(at,ast.parse('__boundary_trace_capture(actual,self.staged)').body[0])
            namespace=dict(cc.__dict__);namespace['__boundary_trace_capture']=self.capture
            exec(compile(ast.fix_missing_locations(tree),'<unchanged-check-stage-with-observer>','exec'),namespace)
            stack.enter_context(patch.object(cc._PublicationProof,'check_stage',namespace['check_stage']))
            yield self
    def result(self):
        return {'logical_key_mismatches':self.logical_mismatches,'access_changes':self.access_changes,'first_mismatch':self.first_mismatch,'stage_comparisons':self.comparisons,'unsupported_identity_values':self.unsupported[:5],'phases':self.rows,
            'scope':'Nonoverlapping innermost spans, actual original calls; no extra proof derivation. Wall/CPU timing not measured.'}


def run_case(tmp_path,*,disk,packed=False,original_observer=False):
    from tests.restore_workflow.fixture import real_server
    from tests.restore_workflow.persistent_session import fixture_case,field_batch
    from tests.restore_workflow.run import Session
    from tests.test_restore_shared_comment_writer import edit
    trace=BoundaryTrace()
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f)
        if packed:
            from tests.test_fresh_packed_workflow import fresh_packed_admission
            admission=fresh_packed_admission()
        else:admission=contextlib.nullcontext()
        with admission:base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',source_offset=6,**route)
        from tests.restore_workflow.scope import measured
        with measured(read_sets=True,allocation_counts=True) if original_observer else contextlib.nullcontext(),trace.installed():
            pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'boundary_value',comment='Atomic public note.'),**route)
            job=None
            try:
                saved=c.complete(pending,**({'member_id':route['member_id']} if disk else {}))
                outcome={'saved':True,'revision_moved':saved['revision']!=base,'error':None}
            except Exception as error:
                outcome={'saved':False,'error':str(error)}
        return {**trace.result(),'outcome':outcome,'disk':disk,'packed':packed}
