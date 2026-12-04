import json
from types import SimpleNamespace

import pytest

from amiga_reversing.tools import foft_balance_experiment as experiment


class Client:
    def __init__(self, balance=150, docked=True, pc=0xAA0):
        self.balance=balance;self.docked=docked;self.pc=pc;self.calls=[]
    def registers(self):return {'pc': self.pc}
    def read_memory(self, address, size):
        if address==experiment.ADDRESS:return self.balance.to_bytes(4, 'big')
        return bytes([0x10 if self.docked else 0]) if address==0x4E37C else bytes(size)
    def request(self, method, params=None):
        self.calls.append((method, params))
        if method=='mem.write': self.balance=int(params['data'],16)


def test_one_balance_edit_records_expected_actual_source_and_new_boundary():
    c=Client();receipt={};field={'name':'gCreditBalance','source_offset':experiment.SOURCE_OFFSET}
    experiment.apply(c,field,receipt=receipt)
    assert c.balance==3000 and receipt['old_value']==150 and receipt['readback_value']==3000
    assert receipt['source_field']==field and not receipt['natural_reachability_admissible']
    assert not receipt['original_media_admission']
    assert c.calls==[('mem.write',{'addr':0x4E75C,'data':'00000bb8','encoding':'hex'}),('reverse_anchor',None)]


@pytest.mark.parametrize('args',[{'balance':151},{'docked':False},{'pc':0xAB0}])
def test_wrong_live_precondition_cannot_write(args):
    c=Client(**args)
    with pytest.raises(ValueError, match="Balance experiment"):
        experiment.apply(c,{},receipt={})
    assert c.calls==[]


@pytest.mark.parametrize('damage',[None,'name','width','mapping','revision'])
def test_effective_owned_source_field_is_required(tmp_path,damage):
    p=tmp_path/'effective.json'
    row={'name':'gCreditBalance','hunk':0,'addr':experiment.SOURCE_OFFSET,
         'end':experiment.SOURCE_OFFSET+4,'type':'data','unit':'long'}
    owner=SimpleNamespace(revision='current',owner=lambda member:('main',0),
        members={'main':{'sha256':'a'*64,'context':{'load_address':0x800}}},
        _analysis_input=lambda *a:(None,p))
    if damage=='name':row['name']='other'
    elif damage=='width':row['end']+=4
    elif damage=='mapping':owner.members['main']['context']['load_address']=0x1000
    elif damage=='revision':owner.revision='old'
    p.write_text(json.dumps({'seeded_entities':[row]}))
    if damage:
        with pytest.raises(ValueError, match="Balance experiment"):
            experiment.source_field(owner,{},'current')
    else:
        field=experiment.source_field(owner,{},'current')
        assert field['width_bytes']==4 and field['source_offset']==0x4DF5C



@pytest.mark.parametrize(('load','save','declared','selected','accepted'),[
    (False,False,'foft-credit-3000','foft-credit-3000',False),
    (True,True,'foft-credit-3000','foft-credit-3000',False),
    (True,False,None,'foft-credit-3000',False),
    (True,False,'foft-credit-3000',None,False),
    (True,False,'foft-credit-3000','foft-credit-3000',True)])
def test_explicit_experiment_is_separate_load_only_and_never_savable(tmp_path,load,save,declared,selected,accepted):
    from amiga_reversing.tools import copperline_session as cli
    path=tmp_path/'scenario.json';path.write_text(json.dumps({'original_media_prefix':'foft',
        'analysis_member_id':'main','checkpoint_experiment':declared,
        'phases':[{'name':'origin','observable':'verified_checkpoint'}]}))
    args=cli.build_parser().parse_args(['--target','amiga_raw_foft','--rom','rom',
        '--floppy0','disk','--original-media-prefix','foft','--scenario',str(path),
        '--state-directory',str(tmp_path/'fresh'),
        *(['--checkpoint-load','root.json']if load else[]),
        *(['--checkpoint-save','next.json']if save else[]),
        *(['--checkpoint-experiment',selected]if selected else[])])
    if accepted:cli._validate_original_launch(args)
    else:
        with pytest.raises(ValueError,match='experiment'):cli._validate_original_launch(args)


@pytest.mark.parametrize(('selector','amount'), [('foft-credit-3000',3000),('foft-credit-4040',4040)])
def test_registered_presets_keep_exact_one_long_write_and_readback(selector,amount):
    c=Client();receipt={}
    experiment.apply(c,{'name':'gCreditBalance'},receipt=receipt,selector=selector)
    assert receipt['experiment']==selector and receipt['new_value']==receipt['readback_value']==amount
    assert not receipt['natural_reachability_admissible'] and not receipt['original_media_admission']
    assert c.calls==[('mem.write',{'addr':experiment.ADDRESS,'data':amount.to_bytes(4,'big').hex(),'encoding':'hex'}),('reverse_anchor',None)]


@pytest.mark.parametrize('args',[{'balance':151},{'docked':False},{'pc':0xAB0}])
def test_fusion_preset_cannot_bypass_existing_live_guards(args):
    c=Client(**args)
    with pytest.raises(ValueError,match='Balance experiment'):
        experiment.apply(c,{},receipt={},selector='foft-credit-4040')
    assert c.calls==[]


@pytest.mark.parametrize('selector',['foft-credit-5000',5000,{'amount':4040}])
def test_unknown_amount_selector_cannot_write(selector):
    c=Client();receipt={}
    with pytest.raises(ValueError,match='registered fixed selector'):
        experiment.apply(c,{},receipt=receipt,selector=selector)
    assert c.calls==[] and receipt=={}


@pytest.mark.parametrize(('declared','selected','save','accepted'),[
    ('foft-credit-4040','foft-credit-4040',False,True),
    ('foft-credit-4040','foft-credit-3000',False,False),
    ('foft-credit-3000','foft-credit-4040',False,False),
    ('foft-credit-4040','foft-credit-4040',True,False)])
def test_fusion_preset_requires_matching_explicit_load_only_recipe(tmp_path,declared,selected,save,accepted):
    from amiga_reversing.tools import copperline_session as cli
    p=tmp_path/'scenario.json';p.write_text(json.dumps({'original_media_prefix':'foft','analysis_member_id':'main','checkpoint_experiment':declared,'phases':[{'name':'saved','observable':'verified_checkpoint'}]}))
    args=cli.build_parser().parse_args(['--target','amiga_raw_foft','--rom','rom','--floppy0','disk','--original-media-prefix','foft','--scenario',str(p),'--state-directory',str(tmp_path/'fresh'),'--checkpoint-load','root.json','--checkpoint-experiment',selected,*(['--checkpoint-save','next.json']if save else[])])
    if accepted:cli._validate_original_launch(args)
    else:
        with pytest.raises(ValueError,match='experiment'):cli._validate_original_launch(args)
