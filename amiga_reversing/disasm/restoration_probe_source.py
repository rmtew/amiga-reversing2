"""Frozen accepted-current source adapter for the existing scenario compiler.

No analyser, rendered listing, journal or cached native program is authority.
Only instruction anchors and one exact direct-payload mapping are supported;
other runtime/overlay contracts remain explicit refusals.
"""
from .behaviour_validation import LoadedSource
from amiga_reversing.tools import definition_checkpoint as dc

LOADED_SOURCE=LoadedSource(__file__)


class FrozenProbeSource:
    def __init__(self,current,target,subject,*,owner=None,project=None):
        LOADED_SOURCE.require_current()
        self.current,self.target,self.subject=current,target,subject
        self.owner,self.project=owner,project
        context=current.manifest['header']['context']
        if context.get('entry_address') is None:raise ValueError('machine probe requires an executable canonical owner')
        self._runtime_observation_views=[{'section_index':0,'source_start':0,'source_end':len(current.raw),
            'base_addr':context['load_address'],'mapping_source':'accepted_current_direct_payload_context'}]
        views=current.value('policy/runtime_observation_views') if 'policy/runtime_observation_views' in current.manifest['groups'] else []
        for view in views:
            if any(view.get(k)!=self._runtime_observation_views[0][k] for k in ('source_start','source_end','base_addr')):
                raise ValueError('ambiguous or noncanonical current runtime mapping')
        if owner is not None:
            self._runtime_member_subject={'target_id':target,'analysis_member_id':owner,
                'artifact_sha256':current.manifest['header']['input']['sha256']}
            self._runtime_member_revision=current.revision

    @staticmethod
    def _pin(subject):
        from amiga_reversing.tools.definition_root_selection import subject_pin
        return subject_pin(subject)

    def binding(self):
        pin=self._pin(self.project if self.project is not None else self.current)
        return {'schema':'restore-frozen-probe-source-v2' if pin is not None else 'restore-frozen-probe-source-v1','adapter_sha256':LOADED_SOURCE.require_current(),'target_id':self.target,
            'subject_revision':self.subject,'owner_revision':self.current.revision,
            **({'definition_root_pin':pin,'owner_root_pin':self._pin(self.current)} if pin is not None else {}),
            'canonical_owner':self.owner,'owner_identity':{k:self.current.manifest['header'][k]
                for k in ('member','input','context','backend_sha256')},
            'source_selections_sha256':dc.sha(dc.canonical(self.current.manifest['groups']['source_selections'])),
            'runtime_view':self._runtime_observation_views[0]}

    def fresh(self):
        LOADED_SOURCE.require_current()
        self.current._fresh_export_subject(self.current.original)
        if self.project is not None:
            self.project.fresh();self.project.validate_inputs()

    def close(self):
        pass  # Borrowed immutable definitions, no native resource to release.

    def row_for_source_identity(self,*,section_index,offset,kind):
        if section_index!=0 or kind!='instruction':raise ValueError('current machine anchors require exact accepted instructions')
        from .restoration_current import _row
        row,_,_=_row(self.current,self.target,{'source_offset':offset,'section_index':0,'row_kind':'instruction'})
        if row['kind']!='instruction':raise ValueError('not an accepted instruction')
        return row

    def row_for_source_offset(self,*,section_index,offset):
        return self.row_for_source_identity(section_index=section_index,offset=offset,kind='instruction')

    def query_payload(self,kind,*,section_index,source_offset,end_offset,offset,limit):
        if kind!='instructions' or section_index!=0:raise ValueError('unsupported frozen source query')
        rows=[{'source_offset':r['source_offset'],'size':r['source_size'],'provenance':'accepted_instruction'}
            for r in self.current._iter_rows('source_selections')
            if r['kind']=='instruction' and source_offset<=r['source_offset']<end_offset]
        rows.sort(key=lambda r:r['source_offset'])
        return {'items':rows[offset:offset+limit],'has_more':offset+limit<len(rows)}

    def validate_scenario(self,scenario):
        allowed={'schema_version','identifier','target_id','direct_payload_contract','phases','input_events',
                 'analysis_member_id','source_revision'}
        if (set(scenario)-allowed or scenario.get('schema_version')!=1 or scenario.get('target_id')!=self.target
                or not isinstance(scenario.get('direct_payload_contract'),str)):
            raise ValueError('current machine probe requires a canonical direct-payload scenario; no legacy scenario compilation fallback')
        if scenario.get('analysis_member_id')!=self.owner:
            raise ValueError('wrong canonical owner for frozen machine probe')
        if scenario.get('source_revision',self.subject)!=self.subject:
            raise ValueError('stale scenario source revision')
        for phase in scenario.get('phases',[]):
            if phase.get('transition','continue')!='continue' or any(k in phase for k in ('loaded_member','runtime_member_plan')):
                raise ValueError('frozen machine probe does not admit function injection or loaded overlays')
            for read in phase.get('capture',{}).get('memory_reads',[]):
                base=self._runtime_observation_views[0]['base_addr']
                if ('region_id' in read or type(read.get('address')) is not int or
                    type(read.get('size')) is not int or not base<=read['address']<read['address']+read['size']<=base+len(self.current.raw)):
                    raise ValueError('memory capture exceeds canonical owner payload')

    def validate_contract(self,contract):
        header=self.current.manifest['header'];context=header['context']
        if (contract.target_id!=self.target or contract.payload_sha256!=header['input']['sha256'] or
            contract.load_address!=context['load_address'] or contract.entrypoint!=context['entry_address'] or
            contract.materialization is not None or contract.initialization is not None or contract.seed_copies or
            contract.runtime_allocation is not None):
            raise ValueError('direct-payload contract differs from frozen canonical source/input mapping')

    def verified_payload(self,verification):
        from . import restoration_verification as receipts
        from .restoration_current import _verification_identity
        if self.owner is None:
            saved=receipts._verified_receipt(self.target,self.subject,verification,current=self.current)
        else:
            root=receipts.load_receipt(self.target,verification.get('receipt_id'))
            if (root.get('kind')!='current_definition_disk_member_build' or root.get('exact') is not True or
                root.get('subject_revision')!=self.subject or root.get('owner_revision')!=self.current.revision or
                root.get('canonical_owner')!=self.owner):
                raise ValueError('wrong or stale canonical member verification receipt')
            from amiga_reversing.tools.definition_root_selection import require_subject_pin
            require_subject_pin(self.project,root.get('definition_root_pin'))
            if root.get('owner_root_pin')!=self._pin(self.current):raise ValueError('different exact owner root pin')
            saved=receipts._verified_receipt(self.target+'__member__'+self.owner,self.current.revision,
                {'receipt_id':root.get('member_verification_id')},current=self.current)
        if (saved.get('current_definition_identity')!=_verification_identity(self.current) or
            saved.get('output_sha256')!=self.current.manifest['header']['input']['sha256']):
            raise ValueError('verified payload differs from frozen owner/input')
        return saved
