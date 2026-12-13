"""Non-operational primary-reference layout comparison, using real saved records.

No service imports this module. Builder dictionaries die before cold reading;
readers receive parent-carried extent references, never an object locator map.
Existing loose children are explicit read-only external inputs. This experiment
cannot qualify migration, publication, or the normal route by itself.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import time
import tracemalloc
import zlib


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()


def sha(raw):return hashlib.sha256(raw).hexdigest()


# Exact existing object-descriptor schemas, from source chunk/range/order
# ownership. Extra fields are semantic extent/owner claims, not a reason to
# lose the physical reference. Unknown shapes stay unclassified.
_REFERENCE_EXTRAS={frozenset(x) for x in (
    (),('format',),('format','domain'),('start','end'),('count','namespace'),
    ('count','start','end','ordinal','section'),
    ('alias_of','count','start','end','ordinal','section'),('start','end','scope'))}


def links(raw):
    """The current routing-node schema and exact object-reference shape only.

    Unclassified descriptors are reported, not treated as an empty closure.
    Broad proof/input metadata is not inferred to be an object by matching a
    hash string. Existing content identity remains distinct from physical hash.
    """
    value=json.loads(raw);result=set();unknown=[]
    if isinstance(value,dict) and set(value)=={'children'}:
        children=base64.b64decode(value['children'],validate=True)
        assert len(children)==512
        from amiga_reversing.tools.definition_key_encoding import EMPTY
        result.update(children[n:n+32].hex() for n in range(0,512,32) if children[n:n+32].hex()!=EMPTY)
        return result,unknown
    if isinstance(value,dict) and set(value)=={'next','run'}:
        return {value['next']},unknown
    def visit(v,path=()):
        if isinstance(v,dict):
            if 'sha256' in v and 'size' in v:
                # Existing extent/type proof schema: binding.input is the
                # admitted original, not a definition-store object. Preserve
                # it literally; this experiment does not re-admit that input.
                if path==('input',) or path[-2:]==('binding','input'):return
                if frozenset(set(v)-{'sha256','size'}) in _REFERENCE_EXTRAS:result.add(v['sha256'])
                else:unknown.append({'path':list(path),'fields':sorted(v)})
                return
            for k,item in v.items():visit(item,path+(k,))
        elif isinstance(v,list):
            for n,item in enumerate(v):visit(item,path+(n,))
    visit(value)
    return result,unknown


# local physical hash + offset + extent length; external loose children carry
# their existing content identity and use that owner's explicit old reader.
REF=struct.Struct('>B32sQI')
HEADER=struct.Struct('>4sII')


class ColdReader:
    """No retained builder, directory, prior-generation search, or whole-set read."""
    def __init__(self,directory,old_root,codec):
        self.directory=Path(directory);self.old_root=Path(old_root);self.codec=codec
        self.bytes=0;self.calls=0;self.decoded_bytes=0

    def read(self,reference,*,set_identity=None):
        external,digest,offset,length=reference
        if type(offset) is not int or type(length) is not int or offset<0 or length<=0:raise ValueError('invalid primary extent')
        if external:
            if offset:raise ValueError('invalid old object offset')
            path=self.old_root/'objects'/(digest+'.json')
        else:
            if set_identity is None:raise ValueError('unbound local extent')
            path=self.directory/(set_identity+'.records')
        try:
            with path.open('rb') as source:source.seek(offset);raw=source.read(length)
        except OSError as error:raise ValueError('missing primary extent') from error
        self.bytes+=len(raw);self.calls+=1
        if len(raw)!=length or sha(raw)!=digest:raise ValueError('changed primary extent')
        if external:return raw,{}
        if self.codec=='canonical':
            record=json.loads(raw)
            payload=base64.b64decode(record['payload'],validate=True)
            children={k:tuple(v) for k,v in record['references']}
        else:
            if raw[:1]==b'Z':
                # A framing length limits decompression to this selected record;
                # malformed/oversized frames never allocate by unauthenticated size.
                expected=int.from_bytes(raw[1:5],'big')
                if expected>16*1024*1024:raise ValueError('oversized primary record')
                decoder=zlib.decompressobj();body=decoder.decompress(raw[5:],expected+1)
                if len(body)!=expected or not decoder.eof or decoder.unused_data:raise ValueError('invalid compressed record')
            elif raw[:1]==b'R':body=raw[1:]
            else:raise ValueError('invalid primary record codec')
            magic,size,count=HEADER.unpack_from(body)
            if magic!=b'PEX1' or len(body)!=HEADER.size+size+count*(32+REF.size):raise ValueError('invalid primary record frame')
            payload=body[HEADER.size:HEADER.size+size];children={}
            at=HEADER.size+size
            for _ in range(count):
                identity=body[at:at+32].hex();external,digest,offset,length=REF.unpack_from(body,at+32)
                if external not in (0,1) or identity in children:raise ValueError('invalid primary reference slots')
                children[identity]=(external,digest.hex(),offset,length);at+=32+REF.size
        self.decoded_bytes+=len(payload)
        required,unknown=links(payload)
        if unknown:raise ValueError('unclassified primary reference coverage')
        if set(children)!=required:raise ValueError('incomplete primary reference slots')
        return payload,children


def build(directory,old_root,records,codec):
    """One write-owned generation; all data durable before naming its root.

    Each changed child is sealed before its parent frame is encoded. Local refs
    are relative to the authenticated set context; they never embed the set's
    own hash. No provisional full-set hash or root rewriting cycle is needed.
    Returned incoming refs are a comparison subject, not a runtime locator DB.
    """
    directory.mkdir(parents=True);data=bytearray();refs={};visiting=set();outside={};unknown=[]
    barriers={'data_file_syncs':0,'directory_syncs':0}
    def emit(identity):
        if identity in refs:return refs[identity]
        if identity not in records:
            path=old_root/'objects'/(identity+'.json')
            try:raw=path.read_bytes()
            except OSError as error:raise ValueError('unclassified or missing referenced object: '+identity) from error
            if sha(raw)!=identity:raise ValueError('changed admitted child')
            outside[identity]=len(raw)
            return (1,identity,0,len(raw))
        if identity in visiting:raise ValueError('cyclic primary record graph')
        visiting.add(identity);payload=records[identity]
        required,other=links(payload)
        if other:raise ValueError('unclassified primary reference coverage: '+str(other))
        children=[(k,emit(k)) for k in sorted(required)]
        if codec=='canonical':raw=canonical({'payload':base64.b64encode(payload).decode(),'references':children})
        else:
            body=HEADER.pack(b'PEX1',len(payload),len(children))+payload+b''.join(
                bytes.fromhex(k)+REF.pack(v[0],bytes.fromhex(v[1]),v[2],v[3]) for k,v in children)
            compressed=b'Z'+len(body).to_bytes(4,'big')+zlib.compress(body,6)
            raw=min((b'R'+body,compressed),key=len)
        reference=(0,sha(raw),len(data),len(raw));data.extend(raw);refs[identity]=reference;visiting.remove(identity)
        return reference
    for identity in sorted(records):emit(identity)
    sealed=bytes(data);identity=sha(sealed);pending=directory/'pending'
    with pending.open('wb') as out:out.write(sealed);out.flush();os.fsync(out.fileno());barriers['data_file_syncs']+=1
    path=directory/(identity+'.records');os.replace(pending,path)
    fd=os.open(directory,os.O_RDONLY)
    try:os.fsync(fd);barriers['directory_syncs']+=1
    finally:os.close(fd)
    return identity,refs,{'stored_bytes':len(data),'changed_records':len(records),'external_children':len(outside),
        'comparison_external_auth_bytes':sum(outside.values()),'unclassified_descriptors':unknown,
        **barriers,
        'builder_peak_payload_lower_bound':sum(map(len,records.values()))+len(data)+len(sealed)}


def compare(directory,old_root,identities):
    directory=Path(directory);old_root=Path(old_root)
    directory.mkdir(parents=True,exist_ok=True)
    records={k:(old_root/'objects'/(k+'.json')).read_bytes() for k in identities}
    assert records and all(sha(v)==k for k,v in records.items())
    # Freeze the public comparison input once, so further pure-codec feedback
    # never repeats media admission/native solving/normal save. Not a store
    # used by Restore or a proposed runtime directory.
    corpus=directory/'corpus';(corpus/'objects').mkdir(parents=True)
    wanted=set(records)
    for raw in records.values():wanted.update(links(raw)[0])
    (corpus/'changed.json').write_bytes(canonical(sorted(records)))
    for identity in sorted(wanted):
        raw=(old_root/'objects'/(identity+'.json')).read_bytes()
        assert sha(raw)==identity
        (corpus/'objects'/(identity+'.json')).write_bytes(raw)
    (corpus/'changed.json').write_bytes(canonical(sorted(records)))
    base=sum(map(len,records.values()));out={}
    for codec in ('canonical','compact'):
        folder=directory/codec
        tracemalloc.start();start=time.perf_counter();cpu=time.thread_time()
        seal,incoming,stats=build(folder,old_root,records,codec)
        stats.update(comparison_build_seconds=time.perf_counter()-start,comparison_build_cpu_seconds=time.thread_time()-cpu,
            comparison_python_traced_peak_bytes=tracemalloc.get_traced_memory()[1])
        tracemalloc.stop()
        # Drop all construction state: only exact incoming references are handed
        # to this cold reader, as they would be by an authenticated parent.
        reader=ColdReader(folder,old_root,codec);samples=[];start=time.perf_counter();cpu=time.thread_time()
        for identity,reference in sorted(incoming.items()):
            before=reader.bytes;raw,children=reader.read(reference,set_identity=seal)
            assert raw==records[identity]
            for logical,child in children.items():
                if logical in records:
                    child_raw,_=reader.read(child,set_identity=seal);assert child_raw==records[logical]
            samples.append({'logical_identity':identity,'payload_bytes':len(raw),'selected_extent_bytes':reference[3],
                'immediate_child_count':len(children),'with_children_read_bytes':reader.bytes-before})
        selected=sum(s['selected_extent_bytes'] for s in samples)
        out[codec]={**stats,'comparison_cold_read_seconds':time.perf_counter()-start,
            'comparison_cold_read_cpu_seconds':time.thread_time()-cpu,'selected_extent_bytes':selected,'baseline_payload_bytes':base,
            'selected_read_no_regression':selected<=base,'write_no_regression':stats['stored_bytes']<=base,
            'largest_selected_extent':max(s['selected_extent_bytes'] for s in samples),
            'small_record_regressions':sum(s['selected_extent_bytes']>s['payload_bytes'] for s in samples),
            'cold_checks':{'all_payloads_exact':True,'parent_carried_changed_children_exact':True,'directory_bytes_read':0},
            'samples':samples}
    return {'layouts':out,'scope':'Layout comparison only; no normal adoption, root transaction, migration or whole-work/latency credit.',
        'baseline':{'new_files':len(records),'content_file_syncs':len(records),'payload_bytes':base}}


def assert_primary_admission(root,storage,observed_hash_reads):
    """Markers alone must not green the normal-route primary-read witness."""
    assert storage is not None and storage.get('schema')=='restore-sealed-record-sets-v1', 'normal saved revision has no sealed changed-record authority'
    from amiga_reversing.tools.definition_primary_references import Identity
    if isinstance(root.get('sha256'),Identity):address=root['sha256'].address.record()
    else:
        assert root.get('reference_schema')=='restore-primary-extent-v1', 'normal reader still resolves digest-only loose objects'
        address=root['address']
    assert address['length']>0 and address['offset']>=0
    assert address['sha256'] and address['set_identity']
    assert any(Path(path).name==address['set_identity']+'.records' and size==address['length'] and digest==address['sha256']
               for path,size,digest in observed_hash_reads), 'normal route did not authenticate its actual primary extent; loose-object markers are not adoption'
