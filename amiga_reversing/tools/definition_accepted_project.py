"""Project-owned accepted generations in the one append authority.

Owner records, callable relations and all changed outputs share one root.
Native semantics and preparation are supplied by the existing shared producer.
"""
import copy
from collections.abc import Mapping
from . import definition_resources as resources,definition_checkpoint as dc
from .definition_append_current import AppendCurrent,SEP,rk,_publish_batch
from .definition_components import DefinitionDependencyConflict
from .definition_append_store import AppendStore,Extent
from pathlib import Path
_SOURCE=Path(__file__);_SHA=dc.sha(_SOURCE.read_bytes())

def auth():resources.read(_SOURCE,sha256=_SHA,category='tool-source')
def edge(callee,caller,site):return '@call/'+callee+'/'+caller+'/'+f'{site:08x}'

class Owners(Mapping):
    def __init__(self,project):self.project=project
    def __iter__(self):return iter(self.project.subject['owners'])
    def __len__(self):return len(self.project.subject['owners'])
    def __getitem__(self,name):
        if name not in self:raise KeyError(name)
        tree=self.project.store.subtree(self.project.tree,name+SEP)
        if tree is None:raise ValueError('accepted owner missing')
        return tree.meaning.hex()
    def __contains__(self,name):return name in self.project.subject['owners']
    def changed_keys(self,other):
        return sorted(n for n in set(self)|set(other) if self.get(n)!=other.get(n))

class AcceptedProject:
    def __init__(self,store,tree,plan,values):
        auth();self.store,self.tree,self.plan=store,tree,plan
        if isinstance(tree,Extent) and hasattr(plan,'authentication_identity') and store.subtree(tree,'@plan/').meaning.hex()!=plan.authentication_identity:
            raise DefinitionDependencyConflict(['accepted input root'])
        self.subject=store.get(tree,'@subject')
        self.directory=store.target_directory;self.project_root=plan.project_root
        self.callable_owner_values=values
        self.root_binding=store.binding(tree);self.revision=self.root_binding.revision
        authority=store.get(tree,'@authority') or {}
        self.record={'inputs':{'schema':'accepted-input-root-v1','revision':plan.revision,'meaning':getattr(plan,'authentication_identity',plan.revision)},
            'owners':{'schema':'accepted-project-owners-v1','meaning':tree.meaning.hex()},**authority}
        self.manifest={'owners':Owners(self),'inputs':self.record['inputs']}
    def at(self,tree):return AcceptedProject(self.store,tree,self.plan,self.callable_owner_values)
    def open_owner(self,owner,original=None,*,check_imports=True):
        if owner not in self.manifest['owners']:raise ValueError('canonical owner not admitted')
        store=copy.copy(self.store);store.project=self;store.logical_owner=owner;store.owner=owner
        source=self.plan._member_source(owner,self.callable_owner_values)
        store.bound_source=source;store.job_identity=str(store.root.resolve())+':'+owner
        current=AppendCurrent(store,self.tree,owner,source)
        if check_imports:
            from .definition_callable_imports import require_current
            require_current(current)
        return current
    def validate_inputs(self):self.store.authenticate_originals()
    def current_head(self):
        current=self.at(self.store.resolve())
        if current.record!=self.record:
            # Owner output changes are expected; input/authority changes are
            # not interchangeable with a held project's exact capabilities.
            if any(current.record.get(k)!=self.record.get(k) for k in ('inputs','input_authority','tool_authority')):
                raise ValueError('current project input ownership changed')
        return {'revision':current.revision,'owners':dict(current.manifest['owners'])}
    def fresh(self,*,owners=None):self.validate_inputs();return self
    def dependents(self,owner):
        prefix='@call/'+owner+'/'
        return sorted({k[len(prefix):].split('/')[0] for k in self.store.keys(self.tree,prefix)})
    def require_import_edges(self,current,rows):
        for row in rows:
            wanted={'caller':current.owner,'callee':row['callee']}
            if self.store.get(self.tree,edge(row['callee']['canonical_owner'],current.owner,row['call_site']))!=wanted:
                raise ValueError('canonical callable relationship missing or changed')
    def relationships(self,before,after):
        from .definition_callable_imports import imports,policy
        old=imports(policy(before));new=imports(policy(after));changes={}
        for row in old:changes[edge(row['callee']['canonical_owner'],before.owner,row['call_site'])]=None
        for row in new:changes[edge(row['callee']['canonical_owner'],after.owner,row['call_site'])]={'caller':after.owner,'callee':row['callee']}
        return changes
    def save_coupled(self,current,directory,source,intents,comments,pending):
        from amiga_reversing.disasm.restoration_current_semantics import _save
        from .definition_callable_imports import imports,policy,local_contracts
        result=_save(current,directory,source,intents,comments,pending,prepare_only=True)
        callee=current.owner
        preview=result['prepared'].stage(current)
        view=self.at(preview.tree)
        updates={callee:result['prepared']};profiles={callee:result['profile']}
        if local_contracts(policy(current))!=local_contracts(result['candidate']['policy']) or current.value('definitions/spans')!=result['candidate']['definitions']['spans']:
            for owner in self.dependents(callee):
                old=self.open_owner(owner,check_imports=False)
                # Old accepted outputs are the preimage. Only the resolver sees
                # the private proposed callee, never a partially published root.
                old.store.project=view
                requests=[('target.function_summary.add',{'hunk':0,'callable_kind':'import','call_site':r['call_site'],
                    'callee':{k:r['callee'][k] for k in ('canonical_owner','entry_offset','function_summary_id')}})
                    for r in imports(policy(old,kind='import')) if r['callee']['canonical_owner']==callee]
                item=_save(old,directory,view.plan._member_source(owner,view.callable_owner_values),requests,[],{},prepare_only=True)
                updates[owner]=item['prepared'];profiles[owner]=item['profile']
        live=self.at(self.store.resolve())
        if live.dependents(callee)!=self.dependents(callee):raise DefinitionDependencyConflict(['canonical callable readers'])
        tree=live.tree;parents={}
        for owner,prepared in sorted(updates.items()):
            parent=live.at(tree).open_owner(owner,check_imports=False);parents[owner]=parent
            proposed=prepared.stage(parent)
            relations=live.relationships(parent,proposed)
            tree=self.store.stage(relations,tree=proposed.tree)
        candidate=live.at(tree)
        for owner in updates:candidate.open_owner(owner)
        from .definition_publication_outcome import PreparedOutcome
        profile={'effective_parent_revision':live.revision,
            'canonical_owners_prepared':sorted(updates),'publication_roots':1,'reconciled_components':0,
            'effective_parent_pin':live.root_binding.record()}
        # Both logical revisions are known before sealing. Physical pin comes
        # only from the successful atomic commit, never from a reopened view.
        profile['coupled_project']={'before':live.revision,'after':tree.meaning.hex()}
        result_outcome=PreparedOutcome.capture(candidate.open_owner(callee),tree,parent=live.root_binding,profile=profile,details=result['authored'])
        changed=self.store.commit({},expected=live.root_binding,staged=tree,outcome=result_outcome)
        pending.update(outcome='accepted',scope='canonical_callable_dependency_cone',result_revision=changed.revision,
            reconciliation={'scope':'canonical_callable_dependency_cone','owners':profiles},reconciled_components=0)
        return changed
