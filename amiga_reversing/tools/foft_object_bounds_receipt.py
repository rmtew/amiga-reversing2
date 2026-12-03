"""Join qualified original runs to the ordinary-object point/scale contracts."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet
from tools.foft_irq_write_audit import require
from tools.foft_object_store_bounds import (
    check_point_transfers,
    check_scale_transfers,
    natural_point_words,
    point_contract,
    scale_contract,
)

from .copperline_bus_trace import read_bus_profile
from .foft_face_span_receipt import summarize as face_receipt
from .foft_object_draw_receipt import _bytes, _literal
from .foft_object_draw_receipt import summarize as object_receipt

OPERAND_WINDOWS = [
    {'name':'scales','address':0xEEB0,'length':252},
    {'name':'points','address':0x1858C,'length':24},
    {'name':'projection','address':0x15BD0,'length':120},
    {'name':'faces','address':0x26FCE,'length':120},
]


def operand_profile(trace):
    profile=read_bus_profile(trace['profile_request']['path'],OPERAND_WINDOWS,4)
    require(profile['profile_summary']['samples_dropped']==0
            and profile['omitted_matching_records']==0
            and profile['frames']==trace['profile']['frames'],
            'operand sidecars differ or matching records are incomplete')
    return profile


def summarize(original,original_recipe,face,face_recipe,owner,member,rows,analysis,identity):
    old=object_receipt(original,original_recipe,owner,member,aligned=True,extra_pitch=64,
        observe_entry=False,capture_buffers=True,trace_raster=True)
    qualified=face_receipt(face,face_recipe,owner,member,rows,analysis,identity)
    section=analysis['sections'][0]if'sections'in analysis else analysis
    native={'point_collection':point_contract(rows,section),'signed_scales':scale_contract(rows,section)}
    old_trace=original['runner']['observation']['scenario']['phases'][-1]['chip_bus_trace']
    phase=face['runner']['observation']['scenario']['phases'][-1]
    sample,expected=natural_point_words(_bytes(phase,'a0',120),_literal(phase,0x15BD0,120))
    profiles={}
    for name,trace in [('original_jsr_interval',old_trace),('face_entry_interval',phase['chip_bus_trace'])]:
        profile=operand_profile(trace)
        profiles[name]={'frames':[{k:f[k]for k in ('frame','partial','slots_sha256','slots_bytes')}
            for f in profile['frames']], 'counts':profile['counts'],
            'point_writes':check_point_transfers(profile['records'],expected),
            'scale_writes':check_scale_transfers(profile['records']) if name=='original_jsr_interval'
                else {'word_writes':0,'scale_initialization_precedes_this_profile':True},
            'matching_transfers':profile['matching_transfers'],'omitted_matching_records':0}
        if name=='face_entry_interval':
            require(not any(c['range']=='scales'and c['access']!='read' for c in profile['counts']),
                    'face-entry profile changes initialized scale data')
        require(not any(c['range']=='faces'and c['access']!='read'for c in profile['counts']),
                'profile writes the sampled face list')
        require(not any(c['access']not in ('read','write')for c in profile['counts']),
                'operand window access direction is unknown')
    return {'kind':'foft_ordinary_object_natural_store_bounds',
        'revision':owner.revision,'original_recipe_sha256':hashlib.sha256(original_recipe).hexdigest(),
        'face_recipe_sha256':qualified['recipe_sha256'],'native_contracts':native,
        'sampled_facing_and_points':sample,'retained_slot_profiles':profiles,
        'existing_callback_entry':old['callback_entry'] if 'callback_entry'in old else
            qualified['actual_model_entry'],
        'point_store_code_or_irq_constness_proved':False,
        'all_callback_stack_dma_or_alias_effects_closed':False,
        'new_runtime_execution':False,'raw_bytes_or_capture_paths_published':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('original-result','original-scenario','face-result','face-scenario','target',
                 'member-path','native-rows','native-analysis','native-identity','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args()
    result=summarize(json.loads(a.original_result.read_bytes()),a.original_scenario.read_bytes(),
        json.loads(a.face_result.read_bytes()),a.face_scenario.read_bytes(),
        DiskSet.load(a.target,project_root=Path.cwd()),a.member_path,
        json.loads(a.native_rows.read_bytes()),json.loads(a.native_analysis.read_bytes()),
        json.loads(a.native_identity.read_bytes()))
    a.output.write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    main()
