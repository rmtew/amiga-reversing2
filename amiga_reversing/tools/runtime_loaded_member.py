"""Observed whole-member loads, separate from boot identity and disk proof.

Plans come from canonical disk-set relations and byte-bearing owners. A load
start retires overlapping root mappings even if the transfer fails; a later
full RAM comparison establishes an affine *observation*, not code admission.
"""
from __future__ import annotations

import hashlib


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_action(action):
    if (not isinstance(action, dict) or action.get('action') not in {'begin', 'verify'}
            or not isinstance(action.get('member_id'), str) or not action['member_id']
            or set(action) != ({'action', 'member_id', 'descriptor_register'}
                              if action.get('action') == 'begin' else {'action', 'member_id'})
            or (action['action'] == 'begin' and action['descriptor_register'] not in
                {f'a{i}' for i in range(7)})):
        raise ValueError('Loaded-member action requires begin/register or verify/member only')


def checked_plan(owner, values, source_member, member_id, *, revision):
    from amiga_reversing.disasm.disk_set import DiskSet
    if DiskSet.load(owner.root, project_root=owner.project_root).revision != revision:
        raise ValueError('Loaded-member owner revision changed')
    members = owner.members
    if source_member not in members or member_id not in members:
        raise ValueError('Unknown loaded member or source')

    def bytes_for(member):
        owner_id, bias = owner.owner(member)
        spec = members[owner_id]
        data = values.get(owner_id)
        if (type(data) is not bytes or len(data) != spec['size'] or _sha(data) != spec['sha256']):
            raise ValueError('Loaded-member requires freshly authenticated full owner bytes')
        part = data[bias:bias+members[member]['size']]
        if len(part) != members[member]['size'] or _sha(part) != members[member]['sha256']:
            raise ValueError('Loaded-member slice differs from canonical identity')
        return owner_id, bias, part

    source_owner, _, source = bytes_for(source_member)
    member_owner, bias, payload = bytes_for(member_id)
    links = [r for r in owner.manifest['relationships'] if r['kind'] == 'load'
             and r['source'] == source_member and r['member'] == member_id]
    if len(links) != 1:
        raise ValueError('Loaded-member requires one unambiguous canonical load relationship')
    link = links[0]
    context = members[member_id]['context']
    source_context = members[source_member]['context']
    size, base, offset, descriptor_size = (link[k] for k in
        ('size', 'destination', 'source_offset', 'source_size'))
    if (context['address_model'] != 'runtime_absolute'
            or source_context['address_model'] != 'runtime_absolute'
            or any(type(v) is not int for v in (size, base, offset, descriptor_size))
            or not 0 < size <= 1024*1024 or not 0 <= base < base+size <= 0x1000000
            or link['member_offset'] != 0 or size != len(payload)
            or base != context['load_address']
            or not 0 < descriptor_size <= 64
            or not 0 <= offset < offset+descriptor_size <= len(source)):
        raise ValueError('Loaded-member requires bounded whole-member absolute transfer')
    descriptor_address = source_context['load_address']+offset
    if not 0 <= descriptor_address < descriptor_address+descriptor_size <= 0x1000000:
        raise ValueError('Loaded-member descriptor address exceeds the runtime domain')
    plan = {'kind': 'canonical_loaded_member_plan', 'target_id': owner.manifest['id'],
        'revision': revision, 'source_member': source_member, 'member_id': member_id,
        'analysis_owner': member_owner, 'owner_sha256': members[member_owner]['sha256'],
        'member_sha256': members[member_id]['sha256'], 'size': size,
        'runtime_base': base, 'source_start': bias, 'source_end': bias+size,
        'descriptor_address': descriptor_address, 'descriptor_size': descriptor_size,
        'descriptor_sha256': _sha(source[offset:offset+descriptor_size]),
        'source_owner': source_owner}
    return plan, payload, source[offset:offset+descriptor_size]


class LoadedMemberObserver:
    """Per-cold-run epochs; no guest writes and no persistent admission receipt."""
    def __init__(self, owner, values, source_member, revision):
        self.owner, self.values = owner, dict(values)
        self.source_member, self.revision = source_member, revision
        self.invalidated = []
        self.pending = None
        self.active = None
        self.epoch = 0
        self.observations = []

    def guard(self, phase):
        from .runtime_identity import phase_identity_view
        plan = phase.get('runtime_member_plan')
        if plan is not None:
            if self.active != (self.epoch, plan):
                raise ValueError('Overlay code requires its currently verified load epoch')
            if checked_plan(self.owner, self.values, self.source_member,
                            plan['member_id'], revision=self.revision)[0] != plan:
                raise ValueError('Overlay code plan differs from current canonical owner')
            if phase.get('identity_view', {}).get('mapping_source') != 'canonical_accepted_code_window':
                raise ValueError('Overlay execution requires an accepted native code identity')
            view = phase.get('runtime_view', {})
            if any(view.get(k) != v for k, v in (('source_start', plan['source_start']),
                    ('source_end', plan['source_end']), ('base_addr', plan['runtime_base']))):
                raise ValueError('Overlay code view differs from its verified member mapping')
            phase_identity_view(phase)
            return
        view = phase_identity_view(phase)
        if view is None:
            raise ValueError('Loaded-member observation requires canonical code identity')
        start = view['base_addr']
        end = start+view['source_end']-view['source_start']
        if any(start < hi and lo < end for lo, hi in self.invalidated):
            raise ValueError('Root code identity overlaps a retired loaded-member mapping')
        writer = phase.get('access_writer_identity')
        if writer:
            self.guard({'runtime_view': writer['identity_view']})
        for avoided in phase.get('avoid_breakpoints', []):
            if any(lo <= avoided['runtime_address'] < hi for lo, hi in self.invalidated):
                raise ValueError('Avoid breakpoint overlaps a retired loaded-member mapping')

    def observe(self, client, action, expected_plan):
        validate_action(action)
        plan, payload, descriptor = checked_plan(self.owner, self.values,
            self.source_member, action['member_id'], revision=self.revision)
        if plan != expected_plan:
            raise ValueError('Compiled loaded-member plan differs from current canonical owner')
        if action['action'] == 'begin':
            # Invalidate before attempting the descriptor check: failure must
            # never make the old main mapping available again.
            self.epoch += 1
            self.invalidated.append((plan['runtime_base'], plan['runtime_base']+plan['size']))
            self.pending = None
            self.active = None
            if (client.registers()[action['descriptor_register']] != plan['descriptor_address']
                    or client.read_memory(plan['descriptor_address'], len(descriptor)) != descriptor):
                raise ValueError('Live loader descriptor does not identify the canonical member')
            before_hash = _sha(client.read_memory(plan['runtime_base'], plan['size']))
            self.pending = (self.epoch, plan)
            status = 'load_started'
        else:
            if self.pending != (self.epoch, plan):
                raise ValueError('Loaded-member verification requires its current observed load start')
            actual = client.read_memory(plan['runtime_base'], plan['size'])
            if actual != payload:
                self.pending = None
                raise ValueError('Loaded-member RAM bytes differ from the canonical member')
            status = 'member_bytes_matched'
            self.pending = None
            self.active = (self.epoch, plan)
        # Recheck immutable inputs and revision after the remote observation.
        if checked_plan(self.owner, self.values, self.source_member,
                        action['member_id'], revision=self.revision)[0] != plan:
            raise ValueError('Loaded-member identity changed during observation')
        receipt = {**plan, 'kind': 'loaded_member_observation', 'epoch': self.epoch,
            'status': status, 'scope': 'sampled_runtime_member',
            'code_execution_admitted': False, 'media_rebuild_verified': False,
            'all_placement_coverage': None,
            **({'destination_sha256_before_load': before_hash} if action['action'] == 'begin' else
               {'installed_sha256': _sha(actual)})}
        self.observations.append(receipt)
        return receipt


    def payload_path(self, phase, root_path):
        self.guard(phase)
        plan = phase.get('runtime_member_plan')
        if plan is None:
            return root_path
        source, _ = self.owner._analysis_input(plan['analysis_owner'], self.values)
        data = source.path.read_bytes()
        spec = self.owner.members[plan['analysis_owner']]
        if len(data) != spec['size'] or _sha(data) != spec['sha256']:
            raise ValueError('Overlay code source file differs from its authenticated owner')
        return source.path
