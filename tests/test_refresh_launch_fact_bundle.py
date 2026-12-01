"""Publication keeps prior redactions, authored history and owner identity."""
import json
from copy import deepcopy

import pytest

from tools.refresh_launch_fact_bundle import (
    asset_identity,
    authored_append,
    owner_identity,
)


def line(**values):return (json.dumps({'action_id':'a','kind':'comment',**values})+'\n').encode()


def test_append_preserves_existing_template_tokens_byte_for_byte():
    template=b'{"old":{"$media_integer":{"offset":0}}}\n';old=b'{"old":42}\n';extra=line(comment='source-backed name')
    assert authored_append(template,old,old+extra)==template+extra


@pytest.mark.parametrize('extra',[line(data_hex='1234'),line(values=[42]),line(comment='/tmp/private/data'),line(comment='C:\\private\\data'),line(comment='$media_integer')])
def test_new_captures_and_private_paths_require_separate_review(extra):
    with pytest.raises(ValueError,match='capture|values|arrays|private|token'):
        authored_append(b'old\n',b'old\n',b'old\n'+extra)


def test_prefix_rewrite_and_unterminated_append_fail():
    with pytest.raises(ValueError,match='prefix'):authored_append(b'old\n',b'old\n',b'changed\n')
    with pytest.raises(ValueError,match='newline'):authored_append(b'old\n',b'old\n',b'old\n{}')


def owner():return {'package_sha256':'old','media':[{'sha256':'media'}],'members':[{'id':'main','sha256':'member','context':{'load_address':2048},'analysis':{'metadata':{'path':'m.json','sha256':'old'},'state':{'manual_actions.jsonl':{'path':'j.jsonl','sha256':'old'},'target_metadata.json':{'path':'base.json','sha256':'base'}}}}]}


def test_only_expected_mutable_digests_are_excluded_from_owner_comparison():
    before=owner();after=deepcopy(before);after['package_sha256']='new';after['members'][0]['analysis']['metadata']['sha256']='new';after['members'][0]['analysis']['state']['manual_actions.jsonl']['sha256']='new'
    assert owner_identity(before)==owner_identity(after)
    for path in ['media','member','context','base']:
        changed=deepcopy(after)
        if path=='media':changed['media'][0]['sha256']='different'
        if path=='member':changed['members'][0]['sha256']='different'
        if path=='context':changed['members'][0]['context']['load_address']=0
        if path=='base':changed['members'][0]['analysis']['state']['target_metadata.json']['sha256']='different'
        assert owner_identity(before)!=owner_identity(changed)


def test_asset_bytes_extent_and_ownership_stay_pinned_when_render_rows_move():
    before={'kind':'asset','path':'assets/sample.bin','sha256':'pinned','size':12,'source_offset':20,'members':['main'],'source_row_id':40,'source_row_count':2}
    after={**before,'source_row_id':50,'source_row_count':3}
    assert asset_identity(before)==asset_identity(after)
    for key,value in [('sha256','wrong'),('size',14),('source_offset',22),('members',['other']),('path','other.bin')]:
        assert asset_identity(before)!=asset_identity({**after,key:value})
