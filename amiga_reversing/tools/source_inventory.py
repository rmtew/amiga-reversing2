"""Inventory native generic labels, disconnected accepted code and raw candidates."""
from __future__ import annotations
import argparse
import json
import hashlib
from pathlib import Path
from amiga_reversing.disasm.binary_source import resolve_target_binary_source
from amiga_reversing.disasm.c_backend import build_listing_artifact_profile_from_binary_source
from amiga_reversing.disasm.effective_metadata import effective_metadata_file
from amiga_reversing.disasm.project_paths import PROJECT_ROOT
from amiga_reversing.disasm.source_inventory import source_inventory, source_worklist


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target',required=True)
    parser.add_argument('--section',type=int,default=0)
    parser.add_argument('--entry-offset',type=lambda s:int(s,0),default=0)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--analysis-json',type=Path,help='Reuse exported native analysis without rebuilding a listing')
    parser.add_argument('--work-list',action='store_true',help='Join accepted-code candidates with existing CFG facts; no admission')
    parser.add_argument('--owner-id',help='Explicit canonical owner identity for a snapshot work list')
    parser.add_argument('--member-id',help='Explicit owner member identity for a snapshot work list')
    parser.add_argument('--source-version',help='Snapshot facts revision; caller must check its receipt')
    parser.add_argument('--work-offset',type=lambda s:int(s,0),action='append',
        help='Limit displayed work items by exact source offset; repeatable')
    parser.add_argument('--evidence-at',nargs=2,action='append',metavar=('SOURCE_OFFSET','LINK'),
        help='Reviewer-provided evidence link, never an inferred execution witness')
    parser.add_argument('--check-bindings',action='store_true',
        help='Exit nonzero for native memory/control operand binding gaps or conflicts; leaves the report for review')
    args=parser.parse_args()
    if args.work_list and not all((args.owner_id,args.member_id,args.source_version)):
        parser.error('--work-list requires --owner-id, --member-id and --source-version')
    if not args.work_list and any((args.work_offset,args.evidence_at,args.owner_id,args.member_id,args.source_version)):
        parser.error('work-list options require --work-list')
    if args.check_bindings and args.work_list:
        parser.error('--check-bindings uses the ordinary inventory, not --work-list')
    links={}
    for offset,link in args.evidence_at or []:
        try: key=int(offset,0)
        except ValueError: parser.error('evidence source offset must be an integer')
        links.setdefault(key,[]).append(link)
    target=(PROJECT_ROOT/'targets'/args.target).resolve()
    if target.parent!=(PROJECT_ROOT/'targets').resolve():
        parser.error('target must be a target directory name')
    if args.analysis_json:
        snapshot=args.analysis_json.read_bytes()
        analysis=json.loads(snapshot)
        provenance=dict(kind='provided_native_analysis_json',sha256=hashlib.sha256(snapshot).hexdigest(),
            target_identity='caller-supplied target name; verify snapshot receipt separately',
            analyzer_identity=None,metadata_identity=None)
    else:
        source=resolve_target_binary_source(target,PROJECT_ROOT)
        with effective_metadata_file(target) as metadata:
            metadata_digest=hashlib.sha256(metadata.read_bytes()).hexdigest()
            artifact=build_listing_artifact_profile_from_binary_source(source,metadata_path=metadata)[2]
        try:
            analysis=artifact.analysis_payload()[0]
        finally:
            artifact.close()
        provenance=dict(kind='built_native_listing',metadata_sha256=metadata_digest)
    payload=source_inventory(analysis,section_index=args.section,entry_offset=args.entry_offset)
    counts=payload['counts']
    if args.work_list:
        payload=source_worklist(analysis,payload,owner_id=args.owner_id,
            member_id=args.member_id,source_version=args.source_version,evidence_links=links)
        if args.work_offset:
            payload['items']=[item for item in payload['items'] if item['start_offset'] in args.work_offset]
        counts={'work_items':len(payload['items'])}
    payload['snapshot_provenance']=provenance
    payload['target']=args.target
    text=json.dumps(payload,indent=2,sort_keys=True)+'\n'
    if args.output:
        args.output.write_text(text)
        print(json.dumps(counts,sort_keys=True))
    else:
        print(text,end='')
    if args.check_bindings and (
            payload['control_reference_audit']['operand_binding_gaps'] or
            any(status != 'symbolic_operand' and count for status,count in
                payload['memory_operand_bindings']['counts'].items())):
        raise SystemExit(1)


if __name__=='__main__':main()
