"""Negative controls for the same persisted-output oracle used by normal CLI."""
import json
from pathlib import Path

import pytest

from tests.restore_workflow.publication import rebuilt_images, digest


def output(tmp_path):
    originals=tmp_path/'original';originals.mkdir()
    built=tmp_path/'built';built.mkdir()
    paths={}
    for name,data in [('dos',b'PUBLIC'),('custom',b'PUBLICUNKNOWN')]:
        path=originals/(name+'.adf');path.write_bytes(data);paths[name]=str(path)
        (built/(name+'.img')).write_bytes(data)
    members={}
    for name,data in [('main',b'\x70\x07\x4e\x75'),('overlay',b'\x70\x09\x4e\x75'),('palette',b'\x01\x02\x03\x04')]:
        members[name]=dict(native_exact=True,vasm_exact=True,sha256=digest(data))
        for assembler in ('native','vasm'):(built/(name+'-'+assembler+'.bin')).write_bytes(data)
    members['return_view']=dict(owner='main',separate_analysis_owner=False)
    proof=dict(exact=True,coverage=dict(complete=True,independent_redecode=True),members=members,
               media={n:dict(sha256=digest(Path(p).read_bytes())) for n,p in paths.items()},subject_revision='frozen')
    (built/'receipt.json').write_text(json.dumps(dict(revision='frozen')))
    return built,paths,proof


def test_persisted_build_oracle_accepts_matching_output(tmp_path):
    rebuilt_images(*output(tmp_path))


@pytest.mark.parametrize('damage',['media','member','receipt','coverage','linked'])
def test_persisted_build_oracle_rejects_false_exact_flags(tmp_path,damage):
    built,paths,proof=output(tmp_path)
    if damage=='media':(built/'dos.img').write_bytes(b'CHANGED')
    elif damage=='member':(built/'main-vasm.bin').write_bytes(b'bad')
    elif damage=='receipt':(built/'receipt.json').write_text('{"revision":"newer"}')
    elif damage=='coverage':proof['coverage']['independent_redecode']=False
    else:proof['members']['return_view']['owner']='overlay'
    with pytest.raises(AssertionError):rebuilt_images(built,paths,proof)
