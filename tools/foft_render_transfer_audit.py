"""Inventory transfers in the accepted native render CFG, without admitting code.

This is a graph envelope, not function ownership, path feasibility, current
pointer closure or a runtime completeness theorem. CFG kinds come from the
existing native IR schema (m68k_ir.h); unconditional BRA also uses JUMP kind 4.
"""
import argparse
import bisect
import hashlib
import json
import re
from collections import defaultdict, deque
from pathlib import Path

from tools.foft_flight_motion_audit import direct_address
from tools.foft_interrupt_frame_audit import direct_vector_installations
from tools.foft_irq_write_audit import require
from tools.foft_render_contract_audit import MAIN_SHA256

ROOT_NAMES=('HartleyControlViewIteration','RunHartleyControlView',
            'UpdateViewStateAndDrawOverlays','ShowGalaxyNavigationMap',
            'RunSystemStatusPanel','RunShipLossTransition','RunPanelInwardShift',
            'RunPanelOutwardShift','fShipsCommand')


def envelope(rows,analysis,roots,anonymous):
    at={r['source_offset']:r for r in rows};blocks=sorted(analysis['blocks'],key=lambda b:b['start_offset']);starts=[b['start_offset']for b in blocks]
    edges=analysis['edges'];by_block=defaultdict(list)
    def locate(pc):
        i=bisect.bisect_right(starts,pc)-1
        return i if i>=0 and pc<blocks[i]['end_offset']else None
    for pc in at:
        i=locate(pc);require(i is not None,'accepted row has no native block');by_block[i].append(pc)
    pending=deque(roots);entered={};instructions=set();seen_edges={}
    while pending:
        pc=pending.popleft();i=locate(pc)
        if i is None:continue
        if i in entered and entered[i]<=pc:continue
        entered[i]=pc;instructions.update(p for p in by_block[i]if p>=pc)
        b=blocks[i]
        for j in range(b['edge_start'],b['edge_start']+b['edge_count']):
            e=edges[j]
            if e['kind']in(1,2,3,4):
                seen_edges[j]=e
                if e['target_offset']in at:pending.append(e['target_offset'])
    candidates=defaultdict(set);unresolved=[]
    for e in seen_edges.values():
        source=e['source_offset'];row=at.get(source);target=e['target_offset']
        if row is None or source not in instructions:continue
        is_transfer=e['kind']==3 or(e['kind']==4 and row['mnemonic']=='jmp')
        if not is_transfer:continue
        if target not in at:unresolved.append({'runtime':source+0x800,'mnemonic':row['mnemonic'],'native_target_offset':target})
        elif target in anonymous:candidates[target].add(source)
    indirect=[]
    for pc in sorted(instructions):
        row=at[pc]
        if row['mnemonic']in('jsr','jmp')and direct_address(row,row['operand_facts'][0])is None:
            targets=sorted({e['target_offset']+0x800 for e in seen_edges.values()if e['source_offset']==pc and e['kind']in(3,4)and e['target_offset']in at})
            indirect.append({'runtime':pc+0x800,'mnemonic':row['mnemonic'],'native_accepted_targets':targets,'current_runtime_target_closure':False})
    return {'accepted_graph_instructions':len(instructions),'visited_native_blocks':len(entered),
            'anonymous_called_or_jmp_targets':[{'runtime':pc+0x800,'callers':sorted(p+0x800 for p in callers)}for pc,callers in sorted(candidates.items())],
            'unresolved_native_transfers':sorted(unresolved,key=lambda e:e['runtime']),
            'register_or_index_carried_transfer_sites':indirect,
            'includes_fallthrough_branch_call_and_jump_edges':True,
            'unconditional_bra_not_misclassified_as_anonymous_function':True,
            'function_ownership_path_feasibility_or_runtime_completeness_proved':False}


def check_source(rows,analysis,metadata,source,data):
    require(len(data)==489472 and hashlib.sha256(data).hexdigest()==MAIN_SHA256,'main identity differs')
    require(all(r['provenance']=='accepted_instruction'and data[r['source_offset']:r['source_offset']+r['size']]==bytes.fromhex(r['bytes'])for r in rows),'accepted bytes differ')
    at={r['source_offset']for r in rows};roots={}
    for name in ROOT_NAMES:
        candidates={r['addr']-0x800 for r in metadata['absolute_code_labels']if r['name']==name and r['addr']-0x800 in at}
        if not candidates:candidates={r['source_offset']for r in analysis['symbol_origins']if r['symbol_name']==name and r['source_offset']in at}
        require(len(candidates)==1,'named render root is missing or ambiguous: '+name);roots[name]=next(iter(candidates))
    vectors=direct_vector_installations(rows)
    vector_roots={f"source_vector_{v['vector']:x}_target_{v['target']:x}":v['target']-0x800 for v in vectors}
    require(all(pc in at for pc in vector_roots.values()),'source-installed interrupt entry is not accepted code')
    roots.update(vector_roots)
    anonymous={int(h,16)-0x800 for h in re.findall(r'^abs_0_([0-9A-F]{8}):',source,re.M)}
    return dict(schema='foft-native-render-transfer-envelope-v1',main_sha256=MAIN_SHA256,
                cpu_source_contract='68000',current_cpu_or_vector_state_observed=False,
                roots_runtime={name:pc+0x800 for name,pc in roots.items()},
                source_vector_installations=vectors,
                current_vector_values_or_dynamic_writers_closed=False,
                **envelope(rows,analysis,roots.values(),anonymous))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in('main','rows','analysis','metadata','source','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();report=check_source(json.loads(a.rows.read_text()),json.loads(a.analysis.read_text()),json.loads(a.metadata.read_text()),a.source.read_text(),a.main.read_bytes());a.output.write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':main()
