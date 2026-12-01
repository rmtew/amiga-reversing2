"""Refresh existing reviewed fact templates from a checked local disk-set owner.

Preserve prior media-integer tokens and journal prefixes. New binary/value
captures need separate reviewed templating; this tool does not publish them.
"""
import argparse
import hashlib
import json
import re
import tempfile
from copy import deepcopy
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.disasm.launch_fact_checkpoints import derive
from amiga_reversing.disasm.media_fact_templates import TOKEN, materialize, safe_path
from amiga_reversing.disasm.target_history import target_lock


def sha(data):return hashlib.sha256(data).hexdigest()


def authored_append(template,old,current):
    if not current.startswith(old):raise ValueError('journal prefix changed')
    suffix=current[len(old):]
    if suffix and not suffix.endswith(b'\n'):raise ValueError('journal append lacks newline')
    def check(value):
        if isinstance(value,dict):
            for key,item in value.items():
                if key in {'data_hex','data_base64','raw_bytes','original_bytes','encoded_bytes','byte_values'}:
                    raise ValueError('new byte capture needs reviewed templating')
                if key=='values' and isinstance(item,list) and item:
                    raise ValueError('new value arrays need reviewed templating')
                check(item)
        elif isinstance(value,list):
            for item in value:check(item)
        elif isinstance(value,str)and(re.search(r'(?:/workspace/|/tmp/|[A-Za-z]:[\\/])',value)or '$media_integer' in value):
            raise ValueError('new private path or token is not an authored fact')
    for line in suffix.splitlines():
        record=json.loads(line)
        if not isinstance(record,dict)or not record.get('action_id')or not record.get('kind'):raise ValueError('invalid appended action')
        check(record)
    return template+suffix


def asset_identity(record):
    # Render-row positions are regenerated; source span, bytes and ownership are not.
    return {k:v for k,v in record.items() if k not in {'source_row_id','source_row_count'}}


def owner_identity(document):
    result=deepcopy(document);result.pop('package_sha256',None)
    for member in result['members']:
        analysis=member.get('analysis')
        if analysis:
            analysis['metadata']['sha256']=None
            for key,record in analysis['state'].items():
                if key in {'manual_actions.jsonl','decision_journal.jsonl'}:record['sha256']=None
    return result


def refresh(bundle,target,members,expected_manifest,project_root):
    with target_lock(target):
        return _refresh_locked(bundle,target,members,expected_manifest,project_root)


def _refresh_locked(bundle,target,members,expected_manifest,project_root):
    original_raw=(bundle/'bundle-manifest.json').read_bytes()
    if sha(original_raw)!=expected_manifest:raise ValueError('stale bundle manifest')
    manifest=json.loads(original_raw);prefix='targets/'+target.name+'/'
    selected=[r for r in manifest['files']if r['path'].startswith(prefix)]
    if not selected:raise ValueError('target is not an existing reviewed bundle owner')
    owner=DiskSet.load(target,project_root=project_root)
    if owner.manifest['id']!=target.name:raise ValueError('target identity differs')
    changes={}
    with tempfile.TemporaryDirectory(prefix='launch-fact-refresh-')as temp:
        temp=Path(temp);old=temp/'old';materialize(bundle,old,members,expected_manifest)
        old_owner=json.loads((old/(prefix+'manifest.json')).read_bytes())
        if owner_identity(old_owner)!=owner_identity(owner.manifest):raise ValueError('media/member/address ownership changed')
        mutable={'manifest.json','source-package-manifest.json'}
        for member in old_owner['members']:
            for key,reference in (member.get('analysis') or {}).get('state',{}).items():
                if key in {'manual_actions.jsonl','decision_journal.jsonl'}:mutable.add(reference['path'])
        old_package=json.loads((old/(prefix+'source-package-manifest.json')).read_text())['manifest']
        old_files={r['path']:r for r in old_package['files']};new_files={r['path']:r for r in owner.package['manifest']['files']}
        if old_files.keys()!=new_files.keys():raise ValueError('package inventory changed')
        for path,record in old_files.items():
            if record['kind']=='asset'and asset_identity(record)!=asset_identity(new_files[path]):raise ValueError('binary asset changed')
        for record in selected:
            relative=record['path'][len(prefix):];current=(target/safe_path(relative)).read_bytes();prior=(old/record['path']).read_bytes()
            if current==prior:continue
            if relative not in mutable:raise ValueError('immutable fact changed: '+relative)
            template=(bundle/record['path']).read_bytes()
            updated=authored_append(template,prior,current)if relative.endswith('.jsonl')else current
            if not relative.endswith('.jsonl')and(b'/workspace/' in updated or b'/tmp/' in updated):raise ValueError('private path in contract')
            record.update(template_sha256=sha(updated),restored_sha256=sha(current))
            if len(TOKEN.findall(updated))!=record['references']:raise ValueError('media token count changed')
            changes[record['path']]=updated
        for record in manifest['derived_files']:
            if not record['path'].startswith(prefix):continue
            relative=record['path'][len(prefix):];data=(target/safe_path(relative)).read_bytes()
            record['sha256']=sha(data)
        new_raw=(json.dumps(manifest,indent=2)+'\n').encode();candidate=temp/'candidate';candidate.mkdir()
        for record in manifest['files']:
            path=record['path'];dest=candidate/safe_path(path);dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(changes.get(path,(bundle/path).read_bytes()))
        (candidate/'bundle-manifest.json').write_bytes(new_raw)
        restored=temp/'new';materialize(candidate,restored,members,sha(new_raw));derive(candidate,restored,members,sha(new_raw))
        for record in manifest['derived_files']:
            if record['path'].startswith(prefix)and(restored/record['path']).read_bytes()!=(target/record['path'][len(prefix):]).read_bytes():raise ValueError('ordered journal does not derive current checkpoint')
    if(bundle/'bundle-manifest.json').read_bytes()!=original_raw:raise ValueError('bundle changed during verification')
    # Validation finishes before publication; preserve all untouched target templates.
    previous={path:(bundle/path).read_bytes()for path in changes};previous['bundle-manifest.json']=original_raw
    try:
        for path,data in {**changes,'bundle-manifest.json':new_raw}.items():(bundle/path).write_bytes(data)
    except BaseException:
        for path,data in previous.items():(bundle/path).write_bytes(data)
        raise
    return {'target_id':target.name,'revision':owner.revision,'changed_templates':sorted(changes),'fact_manifest_sha256':sha(new_raw),'fresh_materialization_and_derived_checkpoints_exact':True}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['bundle','target','project-root','members','expected-manifest','receipt']:parser.add_argument('--'+name,required=True)
    a=parser.parse_args();members={name:Path(path)for name,path in json.loads(Path(a.members).read_text()).items()}
    contract=Path(a.bundle).parent/'recipe-contract.json';value=json.loads(contract.read_text())
    if value['fact_manifest_sha256']!=a.expected_manifest:raise ValueError('recipe contract not bound to original bundle')
    report=refresh(Path(a.bundle),Path(a.target),members,a.expected_manifest,Path(a.project_root))
    value['fact_manifest_sha256']=report['fact_manifest_sha256'];contract.write_text(json.dumps(value,indent=2)+'\n')
    Path(a.receipt).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':main()
