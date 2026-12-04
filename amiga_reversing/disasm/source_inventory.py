"""Deterministic label and disconnected-code inventory from native facts.

Raw terminal-decode candidates are kept separate from accepted CFG blocks.
No label text is interpreted as an address and no candidate is promoted.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
import re

from amiga_reversing.disasm.operand_bindings import memory_operand_binding_audit

GENERIC = re.compile(r'(?:abs|loc|sub|data|table|string|unknown)_\d+_[0-9A-Fa-f]+\Z')


def source_worklist(analysis, inventory, *, owner_id, member_id, source_version,
                    evidence_links=None):
    """Small read-only join of existing inventory and exploratory CFG facts.

    Ranges remain native blocks, not next-label function extents. Context links
    are supplied by the reviewer and never establish reachability or admission.
    This initial view covers accepted-code questions only; raw/mixed data and
    incomplete type contracts remain in the ordinary inventory/catalog.
    """
    from amiga_reversing.disasm.function_facts import analysis_function_facts

    if not all(isinstance(v, str) and v.strip()
               for v in (owner_id, member_id, source_version)):
        raise ValueError('Worklist requires explicit owner, member and source version.')
    section_index = inventory['section_index']
    section = next(s for s in analysis['sections'] if s['section_index'] == section_index)
    functions = {f['source_offset']: f for f in
                 analysis_function_facts(owner_id, analysis)['functions']
                 if f['section_index'] == section_index}
    blocks = {b['start_offset']: b for b in section['blocks']}
    selected = defaultdict(list)
    names = defaultdict(set)
    for row in inventory['generic_labels']:
        if row['ownership'] == 'code' and row['code_role'] in ('called_entry', 'explicit_entry'):
            selected[row['source_offset']].append('generic_callable_candidate')
            names[row['source_offset']].add(row['name'])
    for offset in inventory['blocks_without_inbound']:
        selected[offset].append('no_recorded_synchronous_inbound')
    items = []
    for offset, reasons in sorted(selected.items()):
        block = blocks.get(offset)
        if block is None:
            continue  # Interior labels do not establish a block or routine root.
        function = functions.get(offset)
        items.append(dict(
            work_id=f'{owner_id}/{member_id}/{section_index}:{offset:x}-{block["end_offset"]:x}',
            owner_id=owner_id, member_id=member_id, source_version=source_version,
            section_index=section_index, start_offset=offset, end_offset=block['end_offset'],
            range_kind='native_entry_basic_block', reasons=sorted(set(reasons)),
            names=sorted(names[offset] | set(function['names'] if function else [])),
            native_function_candidate=function,
            entry_evidence=[r for r in section['code_start_refs'] if r['offset'] == offset],
            inbound_references=[r for r in section['rendered_symbol_accesses']
                if r.get('target_section_index') == section_index and r.get('target_offset') == offset
                and r['access_kind'] in ('operand', 'branch_target')],
            reviewer_evidence_links=list((evidence_links or {}).get(offset, [])),
            next_action=('Review the existing witness/context first; resolve the missing static inbound '
                         'or mutable-target contract. No inbound does not mean dead or unexecuted.'
                         if 'no_recorded_synchronous_inbound' in reasons else
                         'Inspect current catalog and caller/callee operands; prove the role before naming.'),
            status='review_candidate_not_admission',
        ))
    return dict(schema='native-source-worklist/v1', items=items,
                scope='accepted generic callable candidates and no-inbound blocks only',
                limits=['caller_supplied_identity_verify_snapshot_receipt',
                        'native_function_ranges_are_exploratory',
                        'no_inbound_is_not_dead_or_runtime_unseen',
                        'reviewer_links_are_context_not_native_proof',
                        'unclassified_bytes_and_incomplete_typing_not_classified_here'])


def control_reference_audit(analysis, *, section_index=0):
    """Audit native source-bound control operands, without parsing assembly.

    An indexed operand's symbolic base is not a destination. Missing numeric
    bindings and dynamic target-set closure remain outside this audit's scope.
    """
    sections = {s['section_index']: s for s in analysis['sections']}
    section = sections[section_index]
    code_ranges = {}
    for index, s in sections.items():
        runs = sorted(s['accepted_code_runs'], key=lambda r: r['start_offset'])
        code_ranges[index] = ([r['start_offset'] for r in runs], runs)

    def is_code(index, offset):
        if index not in code_ranges:
            return False
        starts, runs = code_ranges[index]
        at = bisect_right(starts, offset) - 1
        return at >= 0 and offset < runs[at]['end_offset']

    indirect = {r['offset'] for r in section.get('recovered_indirect_sites', [])}
    rows = {}
    for r in section['rendered_symbol_accesses']:
        if r['access_kind'] != 'branch_target' or r.get('comment_only') or not is_code(section_index, r['offset']):
            continue
        target_section, target = r.get('target_section_index'), r.get('target_offset')
        if target_section is None or target is None:
            continue
        key = (r['offset'], r.get('operand_index'), target_section, target)
        kind = 'indirect_expression_base' if r['offset'] in indirect else 'direct_control_reference'
        status = ('expression_base_not_a_destination' if kind == 'indirect_expression_base' else
                  'accepted_code' if is_code(target_section, target) else 'non_code_destination_requires_review')
        rows[key] = dict(source_offset=r['offset'], operand_index=r.get('operand_index'),
                         target_section_index=target_section, target_offset=target,
                         kind=kind, status=status)
    records = [rows[k] for k in sorted(rows, key=lambda k: (k[0], -1 if k[1] is None else k[1], k[2], k[3]))]
    recovered = {}
    for target_section, target_facts in sections.items():
        for r in target_facts.get('code_start_refs', []):
            if (r.get('source_section_index') != section_index or r.get('reason_name') != 'control_target' or
                    r.get('source_offset') not in indirect or not is_code(section_index, r['source_offset'])):
                continue
            key = (r['source_offset'], target_section, r['offset'], r.get('evidence_kind', 'unknown'))
            recovered[key] = dict(source_offset=r['source_offset'], target_section_index=target_section,
                                  target_offset=r['offset'], evidence_kind=key[3],
                                  status='accepted_code' if is_code(target_section, r['offset']) else
                                  'non_code_destination_requires_review')
    recovered_records = [recovered[k] for k in sorted(recovered)]
    # Discovery can prove a direct edge without publishing its operand binding.
    # Audit that gap from native origins rather than parsing numeric asm text.
    symbolic_edges = {(r['source_offset'], r['target_section_index'], r['target_offset']) for r in records}
    gaps = {}
    for target_section, target_facts in sections.items():
        for ref in target_facts.get('code_start_refs', []):
            source, target = ref.get('source_offset'), ref.get('offset')
            if (ref.get('source_section_index') != section_index or
                    ref.get('reason_name') != 'control_target' or
                    ref.get('evidence_kind') not in ('direct_control_target', 'runtime_control_target') or
                    type(source) is not int or type(target) is not int or source in indirect or
                    not is_code(section_index, source)):
                continue
            key = (source, target_section, target)
            if key not in symbolic_edges:
                gaps[key] = dict(source_offset=source, target_section_index=target_section,
                    target_offset=target, evidence_kind=ref['evidence_kind'],
                    status='missing_symbolic_operand_binding' if is_code(target_section, target) else
                    'unrendered_noncode_control_reference')
    gap_records = [gaps[k] for k in sorted(gaps)]
    return dict(schema='native-control-reference-audit/v1', section_index=section_index,
                scope='native source-bound control operands in accepted code; not execution or exhaustive dynamic targets',
                counts=dict(Counter(r['status'] for r in records)), references=records,
                recovered_target_references=recovered_records,
                recovered_target_status_counts=dict(Counter(r['status'] for r in recovered_records)),
                operand_binding_gaps=gap_records,
                operand_binding_gap_counts=dict(Counter(r['status'] for r in gap_records)),
                indirect_site_status_counts=dict(Counter(r.get('status', 'unknown') for r in section.get('recovered_indirect_sites', []))),
                indirect_sites=[{k: r[k] for k in ('offset', 'status', 'target_count', 'target_set_scope',
                                                 'runtime_target_set_closed', 'table_bounds_status') if k in r}
                                for r in section.get('recovered_indirect_sites', [])])


def source_inventory(analysis, *, section_index=0, entry_offset=0):
    section = next(s for s in analysis['sections'] if s['section_index'] == section_index)
    runs = sorted(section['accepted_code_runs'], key=lambda r:r['start_offset'])
    run_starts = [r['start_offset'] for r in runs]
    def is_code(offset):
        at = bisect_right(run_starts,offset)-1
        return at >= 0 and offset < runs[at]['end_offset']
    labels = {(r['symbol_name'],r['target_offset']) for r in section['rendered_symbol_accesses']
              if r['access_kind'] in ('label_statement','storage_label')
              and r.get('target_section_index') == section_index}
    references = defaultdict(set)
    for r in section['rendered_symbol_accesses']:
        if r['access_kind'] in ('operand','branch_target') and r.get('target_section_index') == section_index:
            references[r['target_offset']].add((r['offset'],r.get('operand_index')))
    incoming_kinds=defaultdict(set)
    for edge in section['edges']:
        if edge.get('kind') in (1,2,3,4):
            incoming_kinds[edge['target_offset']].add(edge['kind'])
    explicit_entries={r['offset'] for r in section['code_start_refs']
                      if r['evidence_kind'] in ('manual_action_log_entry_point','raw_image_entry')}
    roles={1:'fallthrough',2:'branch',3:'call',4:'jump'}
    rows=[]
    for name,offset in sorted(labels,key=lambda row:(row[1],row[0])):
        if not GENERIC.fullmatch(name):
            continue
        ownership = [r['kind_name'] for r in section['range_ownerships']
                     if r['start_offset'] <= offset < r['end_offset']]
        rows.append(dict(name=name,section_index=section_index,source_offset=offset,
                         ownership='code' if is_code(offset) else '|'.join(sorted(set(ownership))) or 'unclassified',
                         inbound_sources=sorted({r[0] for r in references[offset]}),
                         control_inbound_kinds=[roles[k]for k in sorted(incoming_kinds[offset])],
                         code_role=('called_entry' if 3 in incoming_kinds[offset] else
                                    'explicit_entry' if offset in explicit_entries else
                                    'jump_destination' if 4 in incoming_kinds[offset] else
                                    'branch_destination' if 2 in incoming_kinds[offset] else 'fallthrough_or_other')
                                   if is_code(offset) else None,
                         status='unresolved_purpose'))
    blocks=section['blocks'];starts=[b['start_offset']for b in blocks]
    def block_at(offset):
        i=bisect_right(starts,offset)-1
        return i if i>=0 and offset<blocks[i]['end_offset'] and is_code(blocks[i]['start_offset']) else None
    accepted={i for i,b in enumerate(blocks)if is_code(b['start_offset'])}
    adjacency=defaultdict(set);inbound=defaultdict(set)
    for edge in section['edges']:
        source,target=edge['source_block_index'],edge['target_block_index']
        if source in accepted and target in accepted:
            adjacency[source].add(target);inbound[target].add(source)
    # Only synchronous control evidence supplements CFG serialization. Vector
    # installation identifies an asynchronous root, never an installer call.
    evidence={'direct_control_target','runtime_control_target','dispatch_table_control_target',
              'initial_record_control_target','initial_pointer_control_target','staged_record_control_target'}
    for ref in section['code_start_refs']:
        if ref['evidence_kind'] not in evidence or ref.get('source_section_index') != section_index:
            continue
        source,target=block_at(ref['source_offset']),block_at(ref['offset'])
        if source is not None and target is not None:
            adjacency[source].add(target);inbound[target].add(source)
    def closure(roots):
        reached=set();queue=[i for i in roots if i is not None]
        while queue:
            at=queue.pop()
            if at in reached:continue
            reached.add(at);queue.extend(adjacency[at]-reached)
        return reached
    entry=block_at(entry_offset);reached=closure([entry])
    async_roots={block_at(r['offset'])for r in section['code_start_refs']
                 if r['evidence_kind']=='vector_store_control_target'}-{None}
    conditional_roots={block_at(r['target_offset'])for r in section.get('conditional_controls',[])
                       if r['admitted'] and r.get('target_offset')is not None}-{None}
    async_reached=closure(async_roots);conditional_reached=closure(conditional_roots)
    disconnected=accepted-reached
    # Components use undirected connectivity only to group disconnected code;
    # they make no additional directed reachability claim.
    neighbours=defaultdict(set)
    for source,targets in adjacency.items():
        for target in targets:
            neighbours[source].add(target);neighbours[target].add(source)
    components=[];pending=set(disconnected)
    while pending:
        queue=[min(pending)];group=set()
        while queue:
            at=queue.pop()
            if at not in pending:continue
            pending.remove(at);group.add(at);queue.extend(neighbours[at]&pending)
        components.append(sorted(blocks[i]['start_offset']for i in group))
    # Native symbol origins retain canonical scope identity regardless of the
    # lexical spelling selected by the renderer. Missing origins are unknown.
    canonical_locals=None
    if 'symbol_origins' in section:
        canonical_locals=sorted({(r['symbol_name'],r['offset'])for r in section['symbol_origins']
            if re.fullmatch(r'.+?\\+\.[A-Za-z_][A-Za-z_0-9]*',r['symbol_name'])},key=lambda r:(r[1],r[0]))
    component_records=[]
    for starts_in_component in components:
        members={block_at(at)for at in starts_in_component}
        asynchronous=members&async_reached;conditional=members&conditional_reached
        unresolved=members-(asynchronous|conditional)
        causes=[]
        if asynchronous:causes.append('asynchronous_vector_entry')
        if conditional:causes.append('conditional_installation')
        if unresolved:causes.append('unresolved_accepted_code')
        component_records.append(dict(block_starts=starts_in_component,causes=causes,
            asynchronous_blocks=len(asynchronous),conditional_blocks=len(conditional),
            unresolved_blocks=len(unresolved)))
    signals=[{**r,'accepted_code':is_code(r['offset'])}for r in section['orphan_code_signals']]
    return dict(schema='native-source-inventory/v2',section_index=section_index,entry_offset=entry_offset,
        counting_policy=dict(id='native-synchronous-cfg-and-canonical-scopes-v2',
            ordinary_roots=[dict(section_index=section_index,source_offset=entry_offset)],
            supplemental_synchronous_evidence=sorted(evidence),
            async_roots='vector_store_control_target; excluded from ordinary reachability',
            conditional_roots='admitted conditional_controls; excluded from ordinary reachability',
            scoped_labels='unique canonical native symbol-origin identity/address; missing origins are unknown'),
        counts=dict(emitted_labels=len(labels),scoped_labels=None if canonical_locals is None else len(canonical_locals),generic_labels=len(rows),
                    generic_code_labels_by_role=dict(sorted(Counter(r['code_role']for r in rows if r['ownership']=='code').items())),
                    generic_labels_by_ownership=dict(sorted(Counter(r['ownership']for r in rows).items())),
                    accepted_cfg_blocks=len(accepted),entry_connected_blocks=len(reached),
                    disconnected_accepted_blocks=len(disconnected),disconnected_components=len(components),
                    blocks_without_inbound=sum(not inbound[i] for i in accepted if i!=entry),
                    raw_terminal_candidates=sum(not r['accepted_code']for r in signals),
                    asynchronous_entry_blocks=len(async_roots),
                    disconnected_asynchronous_blocks=len(disconnected&async_reached),
                    disconnected_conditional_blocks=len(disconnected&conditional_reached),
                    disconnected_only_asynchronous_blocks=len((disconnected&async_reached)-conditional_reached),
                    disconnected_only_conditional_blocks=len((disconnected&conditional_reached)-async_reached),
                    disconnected_both_conditional_and_asynchronous_blocks=len(disconnected&async_reached&conditional_reached),
                    disconnected_unexplained_blocks=len(disconnected-(async_reached|conditional_reached))),
        generic_labels=rows,disconnected_components=components,
        semantic_local_bindings=None if canonical_locals is None else [dict(name=n,source_offset=o)for n,o in canonical_locals],
        asynchronous_roots=sorted(blocks[i]['start_offset']for i in async_roots),
        conditional_roots=sorted(blocks[i]['start_offset']for i in conditional_roots),
        disconnected_component_records=component_records,
        blocks_without_inbound=[blocks[i]['start_offset']for i in sorted(accepted)if i!=entry and not inbound[i]],
        raw_candidates=signals,control_reference_audit=control_reference_audit(analysis,section_index=section_index),
        memory_operand_bindings=memory_operand_binding_audit(analysis, section_index=section_index))
