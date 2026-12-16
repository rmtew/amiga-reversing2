"""Immutable plan records in the same accepted project root.

DiskSet owns recovery/assembly semantics. This reader supplies authenticated
selected members and relations; full reconstruction is explicit cold work.
"""
from collections.abc import Mapping
from pathlib import Path
from . import definition_checkpoint as dc,definition_resources as resources
from .definition_input_index import IndexedInputPlan
from amiga_reversing.disasm.disk_set import DiskSet

_SOURCE=Path(__file__);_SHA=dc.sha(_SOURCE.read_bytes())
def auth():resources.read(_SOURCE,sha256=_SHA,category='tool-source')
P='@plan/'
LAYOUT='member-recovery-v1'
class Records(Mapping):
    def __init__(self,plan,kind):self.plan,self.prefix=plan,P+kind+'/'
    def __iter__(self):return (k[len(self.prefix):] for k in self.plan.store.keys(self.plan.tree,self.prefix))
    def __len__(self):return sum(1 for _ in self)
    def __getitem__(self,name):
        v=self.plan.store.get(self.plan.tree,self.prefix+name)
        if v is None:raise KeyError(name)
        return v
    def __contains__(self,name):return self.plan.store.find(self.plan.tree,self.prefix+name) is not None

class Members(Records):
    def __init__(self,plan):super().__init__(plan,'member')
    def record(self,name):return super().__getitem__(name)
    def __getitem__(self,name):return self.record(name)['definition']

class AcceptedInputs(IndexedInputPlan):
    @staticmethod
    def encode(record,plan):
        auth();m=record['manifest'];rows={P+'header':{'schema':record['schema'],'revision':record['revision'],
            'extras':{k:v for k,v in record.items() if k not in ('manifest','recipes','revision','schema')},
            'manifest':{k:v for k,v in m.items() if k not in ('members','relationships','media')},
            'media':[r['id'] for r in m['media']], 'layout':LAYOUT},P+'member-order':[r['id'] for r in m['members']],
            P+'relationship-order':[]}
        # Each placement/action has one primary owner. Cold recipe order owns
        # only coordinates, never a second copy of the extraction definition.
        placements={r['id']:[] for r in m['members']}
        for media in m['media']:
            recipe=record['recipes'][media['id']]
            if media['codec']!='byte_ranges':raise ValueError('selected recovery codec not admitted')
            rows[P+'media/'+media['id']]={k:v for k,v in media.items() if k!='outputs'}
            rows[P+'recipe/'+media['id']]={k:v for k,v in recipe.items() if k!='actions'}
            order=[]
            for action in recipe['actions']:
                name=media['outputs'][action['file']]
                placements[name].append({'media':media['id'],'action':action})
                order.append([name,action['file']])
            rows[P+'recipe-order/'+media['id']]=order
        rows.update({P+'member/'+r['id']:{'definition':r,'placements':placements[r['id']]} for r in m['members']})
        for i,r in enumerate(m['relationships']):
            key='embedded/'+r['member'] if r['kind']=='embedded' else 'other/'+f'{i:08x}'
            rows[P+'relationship/'+key]=r;rows[P+'relationship-order'].append(key)
        # Canonical ownership/alias names are admitted relationships. Member
        # payload is not copied into the assembly claim and is checked on use.
        for owner,member in plan.members.items():
            if member['source'] is None:continue
            aliases=[]
            for name,memb in plan.members.items():
                if memb['source'] is None:
                    root,bias=plan.owner(name)
                    if root==owner:aliases.append([name,bias])
            rows[P+'assembly/'+owner]=aliases
        return rows
    def __init__(self,store,tree,directory,project_root,*,subject=None):
        auth();self.store,self.tree=store,tree;self.root=Path(directory);self.project_root=Path(project_root)
        self.record=resources.freeze(store.get(tree,P+'header'));self.current_input_definitions=self.record;self.package=None
        self.authentication_identity=store.subtree(tree,P).meaning.hex()
        if subject is None:subject=store.get(tree,'@subject')
        if not subject or subject.get('input_meaning')!=self.authentication_identity:
            raise ValueError('admitted input root changed or lacks checked ownership')

        if self.record.get('layout')!=LAYOUT:raise ValueError('fresh admitted recovery layout required')
        self._bindings=Members(self);self._links=Records(self,'relationship/embedded')
        self.manifest={**self.record['manifest'],'members':self._bindings.values(),
            'media':[store.get(tree,P+'media/'+name) for name in self.record['media']]}
    def _recipe(self,media):
        self._require_input_definitions()
        header=self.recipe_header(media['id'])
        actions=[]
        for name,file in self.store.get(self.tree,P+'recipe-order/'+media['id']):
            matches=[r['action'] for r in self._bindings.record(name)['placements'] if r['media']==media['id'] and r['action']['file']==file]
            if len(matches)!=1:raise ValueError('missing or ambiguous admitted placement')
            actions.append(matches[0])
        return {**header,'actions':actions}
    def recipe_header(self,media):return self.store.get(self.tree,P+'recipe/'+media)
    def recovery_record(self,name):return self._bindings.record(name)
    def recover_selected(self,paths):
        from amiga_reversing.disasm.disk_set import SelectedRecoveredMembers
        return SelectedRecoveredMembers(self,paths)
    def recover(self,paths):
        # Whole export/build/sealed admission explicitly consumes the cold plan.
        return self.full().recover(paths)
    def analysis_values(self,member_id,body):
        """Selected canonical file and its admitted aliases, never all owners."""
        self._require_input_definitions()
        if body.get('input_mode')!='member' or body.get('media_paths'):
            raise ValueError('select exactly one input_mode: media or member')
        owner,_=self.owner(member_id);paths=body.get('member_paths')
        if not isinstance(paths,dict) or set(paths)!={owner}:raise ValueError('supply exactly the canonical owner file')
        path=Path(paths[owner]).resolve()
        if path.is_relative_to(self.root.resolve()):raise ValueError('member input must be outside analysis owner')
        member,aliases=self.assembly_record(owner)
        data=resources.read(path,sha256=member['sha256'],category='original-input')
        if len(data)!=member['size']:raise ValueError('member input extent differs')
        values={owner:data}
        for name,bias,record in aliases:
            child=data[bias:bias+record['size']]
            if len(child)!=record['size'] or dc.sha(child)!=record['sha256']:raise ValueError('linked member identity differs')
            values[name]=child
        return values
    def _require_input_definitions(self):
        auth()
        if self.current_input_definitions is not self.record or self.package is not None:raise ValueError('accepted input capability rebound')
        if self.record['extras']['tools']!=DiskSet._input_definition_tools():raise ValueError('accepted input implementation changed; re-admit')
    def assembly_names(self):return iter(Records(self,'assembly'))
    def assembly_record(self,owner):
        self._require_input_definitions();member=self.members[owner]
        if member['source'] is None:raise ValueError('not a canonical assembly owner')
        aliases=[]
        for name,bias in self.store.get(self.tree,P+'assembly/'+owner):
            linked=self.members[name]
            if linked['source'] is not None or self.owner(name)!=(owner,bias):raise ValueError('accepted alias ownership changed')
            aliases.append((name,bias,linked))
        return member,aliases
    def _full_media(self,name):
        media=self.store.get(self.tree,P+'media/'+name)
        outputs={file:owner for owner,file in self.store.get(self.tree,P+'recipe-order/'+name)}
        if len(outputs)!=len(self.store.get(self.tree,P+'recipe-order/'+name)):raise ValueError('duplicate admitted output')
        return {**media,'outputs':outputs}
    def input_definitions(self):
        m={**self.record['manifest'],'members':[self.members[n] for n in self.store.get(self.tree,P+'member-order')],
            'media':[self._full_media(n) for n in self.record['media']],
            'relationships':[self.store.get(self.tree,P+'relationship/'+k) for k in self.store.get(self.tree,P+'relationship-order')]}
        result=dc.seal({**self.record['extras'],'schema':self.record['schema'],'manifest':m,
            'recipes':{n:self._recipe({'id':n}) for n in self.record['media']}})
        if result['revision']!=self.revision:raise ValueError('accepted cold input reconstruction differs')
        return result
    def full(self):
        # Explicit cold consumers share one materialization within this exact
        # operation/pin. It is not retained by another request or writer.
        self._require_input_definitions()
        if not hasattr(self,'_cold_plan'):
            self._cold_plan=DiskSet.from_input_definitions(self.root,self.input_definitions(),project_root=self.project_root)
        return self._cold_plan
    def full_manifest(self):return self.full().manifest
