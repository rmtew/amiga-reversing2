"""Canonical compressed key runs over fixed four-bit branch pages.

Beyond the shallow directory, only real branch points occupy pages. Unary
paths are one bounded contiguous run, authenticated with the selected leaf;
siblings are never opened by lookup
or a local update. Definitions remain content-addressed, not an opaque cache.
The same 512-byte digest-vector page is used by every routing/proof and batch
publication path. Its existing compact wire form is canonical for new writes;
legacy hex pages remain authenticated read inputs. An explicit source-record
format additionally routes uint32 coordinates and native source-family IDs directly.
The same traversal and batch planner serve both formats; names keep ordered
compressed UTF-8 routing. Previous historical formats are read-only migration
inputs. One current writer is shared
by canonical owners, member bindings and embedded-view bindings.
"""

import re
import base64
from collections.abc import Mapping

from amiga_reversing.tools import definition_resources as resources
from .definition_primary_references import Identity,Page,PageText,EmptyIdentity
from amiga_reversing.tools.definition_components import _put as _store
from amiga_reversing.tools.definition_components import durable_objects
from amiga_reversing.tools.definition_key_encoding import (
    EMPTY,
    MAX_DEPTH,
    _route,
)
from amiga_reversing.tools.definition_key_encoding import (
    _digits as _digits,
)

# A fixed shallow directory covers the first encoded UTF-8 character (9 bits,
# rounded to three nibbles). Unrelated initial-character buckets cannot reshape
# its lookup work; longer unary paths are compressed, not padded or scanned.
DIRECTORY_DEPTH = 3
PREVIOUS_FORMAT = "definition-key-runs-v1"
FORMAT = "definition-key-runs-v2"
PREVIOUS_SOURCE_FORMAT = "definition-source-records-v1"
SOURCE_FORMAT = "definition-source-records-v2"
SOURCE_DOMAINS = {"source-offset32", "source-symbols", "source-groups", "source-families-v2", "source-intervals-v2"}
PAGE_FORMAT = "definition-key-page-v1"
BINARY_FORMAT = "definition-key-path-v1"
_PAGE = re.compile(r"[0-9a-f]{1024}\Z")
_RUN = re.compile(r"[0-9a-f]+\Z")
EMPTY_DIGEST = bytes.fromhex(EMPTY)
EMPTY_PAGE_BYTES = EMPTY_DIGEST * 16


def page_children(page):
    """Yield only present child identities from a contiguous digest vector."""
    for digit in range(16):
        if not page.startswith(EMPTY_DIGEST,digit*32):
            yield digit,page_child(page,digit)


def page_child(page,digit):
    return page.children[digit] if isinstance(page,Page) else page[digit*32:(digit+1)*32].hex()


_ID = re.compile(r"[0-9a-f]{64}\Z")


def _put(root, value):
    # One current page writer for every owner, relationship and chunk map.
    # The accepted v1 reader already knows this wire shape; old hex pages are
    # immutable read compatibility, never reconstructed to warm a new cache.
    if isinstance(value,dict) and set(value)=={'page'}:
        page=value['page']
        if not isinstance(page,bytes) or len(page)!=512:
            raise ValueError('invalid owned index page')
        text=base64.b64encode(page).decode('ascii')
        value={'children':PageText(text,page.children) if isinstance(page,Page) else text}
    return _store(root, value, category="index")


def _reference(root, identity):
    if isinstance(identity,Identity):return {'sha256':identity,'size':identity.logical_size}
    raw = resources.read(
        root / "objects" / (identity + ".json"), sha256=identity, category="index"
    )
    return {"sha256": identity, "size": len(raw)}


def _node(root, identity, *, size=None):
    if isinstance(identity,EmptyIdentity):
        if identity!=EMPTY or size is not None and size!=14:raise ValueError('invalid complete-empty child')
        return ('empty',)
    if not isinstance(identity, str) or _ID.fullmatch(identity) is None:
        raise ValueError("invalid definition index identity")
    frame = resources.current()
    cache = getattr(frame, "index_nodes", None) if frame else None
    if cache is None and frame is not None:
        cache = frame.index_nodes = {}
    # A node is an immutable, authenticated member of this request's read set.
    # Reuse the existing decoded snapshot before rebuilding its path/read call.
    # Bind the backing root too: equal digests at another path require admission.
    cache_key = (FORMAT, root, identity,identity.binding if isinstance(identity,Identity) else None)
    if cache is not None and cache_key in cache:
        length, result = cache[cache_key]
        if size is not None and length != size:
            raise ValueError("consumed input bytes do not match identity")
        return result
    if isinstance(identity,Identity):
        from .definition_components import _read
        value=_read(root,{'sha256':identity,'size':identity.logical_size},category='index')
        from .definition_primary_references import require_node_references
        require_node_references(value)
        length=identity.logical_size
        if size is not None and length!=size:raise ValueError('primary index size differs')
    else:
        raw = resources.read(root / "objects" / (identity + ".json"),sha256=identity,size=size,category="index")
        value = resources.parse_object(raw);length=len(raw)
    compact_page=False
    if isinstance(value,dict) and set(value)=={'children'}:
        try:
            children=base64.b64decode(value['children'],validate=True)
        except (ValueError,TypeError) as error:raise ValueError('invalid compact index children') from error
        if len(children)!=512 or base64.b64encode(children).decode('ascii')!=value['children']:
            raise ValueError('invalid compact index child width')
        value={'page':Page(value['children'].children) if isinstance(value['children'],PageText) else children};compact_page=True
    if isinstance(value, dict) and set(value) == {"empty"} and value["empty"] is True:
        result = ("empty",)
    elif (
        isinstance(value, dict)
        and set(value) == {"page"}
        and ((isinstance(value["page"],bytes) and len(value["page"])==512) or
             (isinstance(value["page"],str) and _PAGE.fullmatch(value["page"])))
    ):
        page=value["page"] if isinstance(value["page"],bytes) else bytes.fromhex(value["page"])
        if page==EMPTY_PAGE_BYTES:raise ValueError("invalid empty index page")
        result = ("page", page, compact_page)
    elif (
        isinstance(value, dict)
        and set(value) == {"run", "next"}
        and isinstance(value["run"], str)
        and len(value["run"]) <= MAX_DEPTH
        and _RUN.fullmatch(value["run"])
        and isinstance(value["next"], str)
        and _ID.fullmatch(value["next"])
        and value["next"] != EMPTY
    ):
        result = ("run", bytes(int(n, 16) for n in value["run"]), value["next"])
    elif (
        isinstance(value, dict)
        and set(value) == {"key", "value"}
        and isinstance(value["key"], str)
    ):
        result = ("leaf", value["key"], resources.freeze(value["value"]))
    else:
        raise ValueError("invalid definition key-page/run node")
    if cache is not None:
        cache[cache_key] = (length, result)
    return result


def _run(root, prefix, child):
    if child["sha256"] == EMPTY or not prefix:
        return child
    row = _node(root, child["sha256"])
    if row[0] == "run":
        prefix = bytes(prefix) + row[1]
        child = {"sha256": row[2]}
    if len(prefix) > MAX_DEPTH:
        raise ValueError("definition index run exceeds key boundary")
    return _put(
        root, {"run": "".join(format(n, "x") for n in prefix), "next": child["sha256"]}
    )


def _suffix(root, prefix, depth, child, *, minimum=DIRECTORY_DEPTH):
    directory = min(len(prefix), max(0, minimum - depth))
    child = _run(root, prefix[directory:], child)
    for digit in reversed(prefix[:directory]):
        at = digit * 32
        child = _put(
            root, {"page": Page([child["sha256"] if n==digit else EMPTY for n in range(16)])}
        )
    return child


def _validate_page_depth(row, depth, minimum=DIRECTORY_DEPTH):
    if (
        depth >= minimum
        and sum(not row[1].startswith(EMPTY_DIGEST,n*32) for n in range(16)) < 2
    ):
        raise ValueError("noncanonical unary key-page outside directory")


def _branch(root, page, depth, *, minimum=DIRECTORY_DEPTH):
    children = list(page_children(page))
    if not children:
        return _put(root, {"empty": True})
    if len(children) == 1 and depth >= minimum:
        digit, child = children[0]
        return _run(root, (digit,), _reference(root, child))
    return _put(root, {"page": page})


def _prefix_selection(prefixes):
    """One immutable query plan, not a second index or a per-node cache.

    Lexically sorted, prefix-free ranges admit a predecessor/successor proof.
    Covering ancestor prefixes subsume descendants; None (all) and [] (none)
    remain distinct. Every selected node still passes the same authenticated
    decoder, depth and canonical ownership checks in the primary walker.
    """
    from bisect import bisect_left
    if prefixes is None:return lambda prefix:True
    minimal=[]
    for prefix in sorted(set(prefixes)):
        if not minimal or not prefix.startswith(minimal[-1]):minimal.append(prefix)
    wanted=tuple(minimal)
    def selected(prefix):
        position=bisect_left(wanted,prefix)
        return ((position<len(wanted) and wanted[position].startswith(prefix)) or
                (position>0 and prefix.startswith(wanted[position-1])))
    return selected


class OwnerIndex(Mapping):
    def __init__(self, root, descriptor):
        if (
            not isinstance(descriptor, dict)
            or not {"sha256", "size"} <= descriptor.keys()
            or type(descriptor["size"]) is not int
            or descriptor["size"] < 0
        ):
            raise ValueError("invalid definition index root binding")
        self.root, self.descriptor = root, descriptor
        self.legacy = None
        self.domain=descriptor.get("domain")
        self.typed=descriptor.get("format") in (SOURCE_FORMAT,PREVIOUS_SOURCE_FORMAT)
        if self.typed and (self.domain not in SOURCE_DOMAINS or set(descriptor)!={"sha256","size","format","domain"}):raise ValueError("unknown source index domain/binding")
        if not self.typed and self.domain is not None:raise ValueError("unexpected index domain")
        kind = descriptor.get("format")
        self.writable = kind in (FORMAT,SOURCE_FORMAT)
        if kind == PAGE_FORMAT:
            from amiga_reversing.tools.definition_page_index import PageOwnerIndex

            self.legacy = PageOwnerIndex(root, descriptor)
        elif kind == BINARY_FORMAT:
            from amiga_reversing.tools.definition_binary_index import BinaryOwnerIndex

            self.legacy = BinaryOwnerIndex(root, descriptor)
        elif kind is None and "format" not in descriptor:
            from amiga_reversing.tools.definition_legacy_index import LegacyOwnerIndex

            self.legacy = LegacyOwnerIndex(root, descriptor)
        elif kind not in (FORMAT,SOURCE_FORMAT,PREVIOUS_FORMAT,PREVIOUS_SOURCE_FORMAT):
            raise ValueError("incompatible definition index format")

    def _read_node(self,identity,*,size=None):
        row=_node(self.root,identity,size=size)
        if self.writable and row[0]=='page' and not row[2]:
            raise ValueError('legacy node wire requires explicit index migration')
        return row

    def route(self,key):
        if self.domain in ("source-families-v2","source-intervals-v2"):
            from .definition_source_routing import route
            return route(self.domain,key,_route)
        if self.domain=='source-offset32':
            if not isinstance(key,str) or re.fullmatch(r'00000000:[0-9a-f]{8}',key) is None:
                raise ValueError('source coordinate requires canonical section-zero uint32')
            return bytes(int(n,16) for n in key[9:])
        if self.domain=='source-symbols':
            if isinstance(key,str) and key.startswith('n:'):return b'\x00'+_route(key[2:])
            if isinstance(key,str) and re.fullmatch(r's:[0-9a-f]{8}',key):return b'\x01'+bytes(int(n,16) for n in key[2:])
            if isinstance(key,str) and re.fullmatch(r'u:0000000[0-9a-f]:[0-9a-f]{8}',key):
                return bytes((2,int(key[9],16)))+bytes(int(n,16) for n in key[11:])
            match=re.fullmatch(r'u:00000002:([np]):([0-9a-f]{8}):([0-9a-f]{8})',key) if isinstance(key,str) else None
            if match:return bytes((3,0 if match[1]=='n' else 1))+bytes(int(n,16) for n in match[2]+match[3])
            raise ValueError('source symbol coordinate is outside the admitted domain')
        return _route(key)

    def minimum(self,prefix):
        if self.domain in ("source-families-v2","source-intervals-v2"):
            from .definition_source_routing import minimum
            return minimum(self.domain,prefix)
        if self.domain=='source-offset32':return 8
        if self.domain=='source-symbols':
            return {0:4,1:9,2:10,3:1}[prefix[0]] if prefix else 1
        return DIRECTORY_DEPTH

    def __getitem__(self, key):
        if self.legacy is not None:
            return self.legacy[key]
        digits, depth, previous = self.route(key), 0, None
        identity = self.descriptor["sha256"]
        while True:
            row = self._read_node(
                identity,
                size=self.descriptor["size"] if previous is None else None,
            )
            if row[0] == "empty":
                raise KeyError(key)
            if row[0] == "leaf":
                if depth != len(digits) or row[1] != key:
                    raise ValueError("key-page leaf has wrong ownership")
                return row[2]
            if row[0] == "run":
                if (
                    previous == "run"
                    or depth < self.minimum(digits[:depth])
                    or depth + len(row[1]) > MAX_DEPTH
                ):
                    raise ValueError("noncanonical definition index run")
                if digits[depth : depth + len(row[1])] != row[1]:
                    raise KeyError(key)
                depth += len(row[1])
                identity = row[2]
            else:
                _validate_page_depth(row, depth,self.minimum(digits[:depth]))
                if depth >= len(digits):
                    raise ValueError("index path exceeds key boundary")
                identity = page_child(row[1],digits[depth])
                depth += 1
            previous = row[0]

    def __iter__(self):
        if self.domain=="source-families-v2":
            yield from sorted(self._iter_routes())
        else:yield from self._iter_routes()

    def _iter_routes(self, *, prefixes=None):
        for key,_ in self._iter_items(prefixes=prefixes):yield key

    def _iter_items(self, *, prefixes=None):
        if self.legacy is not None:
            for key in self.legacy:yield key,self.legacy[key]
            return
        stack = [(self.descriptor["sha256"], b"", None)]
        empty = False
        selected=_prefix_selection(prefixes)
        while stack:
            identity, prefix, previous = stack.pop()
            if not selected(prefix):continue
            row = self._read_node(
                identity,
                size=self.descriptor["size"] if previous is None else None,
            )
            if row[0] == "empty":
                continue
            if row[0] == "leaf":
                if self.route(row[1]) != prefix:
                    raise ValueError("key-page leaf has wrong ownership")
                yield row[1],row[2]
            elif row[0] == "run":
                if (
                    previous == "run"
                    or len(prefix) < self.minimum(prefix)
                    or len(prefix) + len(row[1]) > MAX_DEPTH
                ):
                    raise ValueError("noncanonical definition index run")
                stack.append((row[2], prefix + row[1], "run"))
            else:
                _validate_page_depth(row, len(prefix),self.minimum(prefix))
                if len(prefix) >= MAX_DEPTH:
                    raise ValueError("definition index key exceeds inventory bound")
                for digit in range(15, -1, -1):
                    next_prefix=prefix+bytes((digit,))
                    if not selected(next_prefix):continue
                    if row[1].startswith(EMPTY_DIGEST,digit*32):
                        child=page_child(row[1],digit)
                        if not empty or not isinstance(child,EmptyIdentity):empty=child
                    else:
                        stack.append((page_child(row[1],digit), next_prefix, "page"))
        if empty:
            _node(self.root, empty)

    def changed_keys(self, other):
        """Compare immutable tries, opening only differing subtrees.

        Runs are traversed as virtual branches so insertion/removal that splits
        or joins a run does not force enumeration of its unchanged siblings.
        Historical encodings remain explicit full-iteration migration inputs.
        This is a delta, not a full snapshot corruption audit.
        """
        if not isinstance(other, OwnerIndex):
            raise TypeError("index delta requires an immutable index")
        if self.legacy is not None or other.legacy is not None or self.domain!=other.domain or self.writable!=other.writable:
            return sorted(key for key in self.keys() | other.keys()
                          if self.get(key) != other.get(key) or
                          (key in self) != (key in other))
        # State: content identity, pending virtual run, prior node, root size.
        def initial(index):
            return (index.descriptor['sha256'], b'', None, index.descriptor['size'])

        def expand(index, state, prefix):
            if state is None:
                return None, {}
            identity, pending, previous, size = state
            if pending:
                return None, {pending[0]: (identity, pending[1:], 'run', None)}
            row = index._read_node(identity, size=size)
            if row[0] == 'empty':
                return None, {}
            if row[0] == 'leaf':
                if index.route(row[1]) != prefix:
                    raise ValueError("key-page leaf has wrong ownership")
                return (row[1], row[2]), {}
            if row[0] == 'run':
                if (previous == 'run' or len(prefix) < index.minimum(prefix) or
                        len(prefix) + len(row[1]) > MAX_DEPTH):
                    raise ValueError("noncanonical definition index run")
                return None, {row[1][0]: (row[2], row[1][1:], 'run', None)}
            _validate_page_depth(row, len(prefix),index.minimum(prefix))
            if len(prefix) >= MAX_DEPTH:
                raise ValueError("definition index key exceeds inventory bound")
            return None, {digit: (child, b'', 'page', None)
                for digit,child in page_children(row[1])}

        changed = []
        stack = [(initial(self), initial(other), b'')]
        while stack:
            left, right, prefix = stack.pop()
            if left is not None and right is not None and left[:2] == right[:2]:
                continue
            a, aa = expand(self, left, prefix)
            b, bb = expand(other, right, prefix)
            if a is not None or b is not None:
                if aa or bb:
                    raise ValueError("definition index leaf overlaps a branch")
                if a != b:
                    changed.extend({r[0] for r in (a,b) if r is not None})
            else:
                for digit in sorted(aa.keys() | bb.keys(), reverse=True):
                    stack.append((aa.get(digit), bb.get(digit), prefix+bytes((digit,))))
        return sorted(changed)

    def floor(self, key):
        """Greatest admitted key <= key, authenticating only search paths.

        Prefix-free UTF-8 routes preserve byte order. Pending lesser branches
        are fallback paths, not an inventory walk; the first leaf is maximal.
        """
        if self.legacy is not None:
            raise ValueError("legacy definition index requires explicit migration")
        if self.domain=="source-families-v2":
            raise ValueError('source-family namespace is not an address index')
        goal = self.route(key)
        stack = [(self.descriptor["sha256"], b"", None)]
        while stack:
            identity, prefix, previous = stack.pop()
            if prefix > goal[:len(prefix)]:
                continue
            row = self._read_node(identity,
                        size=self.descriptor["size"] if previous is None else None)
            if row[0] == "empty":
                continue
            if row[0] == "leaf":
                if self.route(row[1]) != prefix:
                    raise ValueError("key-page leaf has wrong ownership")
                return row[1], row[2]
            if row[0] == "run":
                if previous == "run" or len(prefix) < self.minimum(prefix) or len(prefix)+len(row[1]) > MAX_DEPTH:
                    raise ValueError("noncanonical definition index run")
                stack.append((row[2], prefix+row[1], "run"))
            else:
                _validate_page_depth(row, len(prefix),self.minimum(prefix))
                if len(prefix) >= MAX_DEPTH:
                    raise ValueError("definition index key exceeds inventory bound")
                for digit,child in page_children(row[1]):
                    stack.append((child, prefix+bytes((digit,)), "page"))
        return None

    def __len__(self):
        return sum(1 for _ in self)

    def __deepcopy__(self, memo):
        return dict(self)

    def __eq__(self, other):
        return isinstance(other, Mapping) and dict(self) == dict(other)

    @classmethod
    def create(cls, root, items, *, domain=None):
        # Build from sorted compact routes, not one allocated dictionary per
        # key nibble. This is one-time admission, never part of a local save.
        mode=cls(root,{"sha256":EMPTY,"size":14,**({"format":SOURCE_FORMAT,"domain":domain} if domain else {"format":FORMAT})})
        rows = sorted((mode.route(k), k, v) for k, v in items.items())
        with durable_objects(root):
            empty = _put(root, {"empty": True})
            results, stack = {}, [(0, len(rows), 0, None)]
            while stack:
                lo, hi, depth, pending = stack.pop()
                token = (lo, hi, depth)
                if lo == hi:
                    results[token] = empty
                elif hi - lo == 1:
                    digits, key, value = rows[lo]
                    leaf = _put(root, {"key": key, "value": value})
                    results[token] = _suffix(root, digits[depth:], depth, leaf,minimum=mode.minimum(digits))
                elif pending is not None:
                    kind, payload = pending
                    if kind == "run":
                        end = payload
                        results[token] = _run(
                            root, rows[lo][0][depth:end], results[(lo, hi, end)]
                        )
                    else:
                        children = {
                            digit: results[(a, b, depth + 1)]["sha256"]
                            for digit, a, b in payload
                        }
                        results[token] = _branch(
                            root,
                            Page([children.get(n,EMPTY) for n in range(16)]),
                            depth,minimum=mode.minimum(rows[lo][0][:depth]),
                        )
                else:
                    first, last = rows[lo][0], rows[hi - 1][0]
                    end = depth
                    while end < min(len(first), len(last)) and first[end] == last[end]:
                        end += 1
                    if end > depth and depth >= mode.minimum(rows[lo][0][:depth]):
                        stack.extend(
                            [(lo, hi, depth, ("run", end)), (lo, hi, end, None)]
                        )
                    else:
                        groups, a = [], lo
                        while a < hi:
                            digit, b = rows[a][0][depth], a + 1
                            while b < hi and rows[b][0][depth] == digit:
                                b += 1
                            groups.append((digit, a, b))
                            a = b
                        stack.append((lo, hi, depth, ("page", groups)))
                        stack.extend((a, b, depth + 1, None) for _, a, b in groups)
            descriptor = {**results[(0, len(rows), 0)], "format": SOURCE_FORMAT if domain else FORMAT, **({"domain":domain} if domain else {})}
        return cls(root, descriptor)

    def with_value(self, key, value):
        return self.changed({key:value})

    def without_value(self, key):
        return self.changed({}, removed=(key,))

    def changed(self, values, removed=()):
        """Plan one touched-path union, then durably emit only its final nodes.

        Mutable nodes are transaction-local, not retained revision authority.
        Unchanged children remain authenticated content references. No path is
        serialized between edits, and no HEAD is published by this constructor.
        """
        if not self.writable:
            raise ValueError("legacy definition index requires explicit migration")
        edits={key:(value,False) for key,value in values.items()}
        edits.update((key,(None,True)) for key in removed)
        root=_EditNode(self.descriptor['sha256'],self.descriptor['size'])
        for key,(value,remove) in sorted(edits.items()):
            digits=self.route(key);node=root;depth=0;previous=None;path=[]
            while True:
                row=node.load(self.root)
                if row[0]=='empty':
                    if remove:
                        if key in values:break  # put/remove of an absent key is a net no-op
                        raise KeyError(key)
                    node.assign(_edit_suffix(digits[depth:],depth,_EditNode.leaf(key,value),minimum=self.minimum(digits)))
                    break
                if row[0]=='leaf':
                    if depth!=len(digits) or row[1]!=key:
                        raise ValueError('key-page leaf has wrong ownership')
                    if not remove and row[2]==value:break
                    node.assign(_EditNode.empty() if remove else _EditNode.leaf(key,value))
                    break
                if row[0]=='run':
                    if previous=='run' or depth<self.minimum(digits[:depth]) or depth+len(row[1])>MAX_DEPTH:
                        raise ValueError('noncanonical definition index run')
                    skip=row[1];common=0
                    while common<len(skip) and depth+common<len(digits) and skip[common]==digits[depth+common]:common+=1
                    if common!=len(skip):
                        if remove:
                            if key in values:break
                            raise KeyError(key)
                        if depth+common==len(digits):raise ValueError('index run crosses key boundary')
                        old=_edit_run(skip[common+1:],node.run_child())
                        new=_edit_run(digits[depth+common+1:],_EditNode.leaf(key,value))
                        branch=_EditNode.page({skip[common]:old,digits[depth+common]:new})
                        node.assign(_edit_run(skip[:common],branch))
                        break
                    path.append(node);node=node.run_child();depth+=len(skip)
                else:
                    if not node.dirty:_validate_page_depth(row,depth,self.minimum(digits[:depth]))
                    if depth>=len(digits):raise ValueError('index path exceeds key boundary')
                    path.append(node);node=node.page_child(digits[depth]);depth+=1
                previous=row[0]
            if node.dirty:
                for parent in path:parent.dirty=True
        if not root.dirty:return self
        # Normalize first, so merged virtual runs/pages are never written and
        # fsynced only to become unreachable at their parent's normalization.
        stack=[(root,b'',False)]
        while stack:
            node,prefix,ready=stack.pop();depth=len(prefix)
            if not node.dirty:continue
            if not ready:
                stack.append((node,prefix,True))
                if node.row[0]=='run':stack.append((node.run_child(),prefix+node.row[1],False))
                elif node.row[0]=='page':
                    stack.extend((child,prefix+bytes((digit,)),False) for digit,child in node.children.items())
                continue
            if node.row[0]=='page':
                live=[n for n in range(16) if not node.page_empty(n)]
                if not live:node.assign(_EditNode.empty())
                elif len(live)==1 and depth>=self.minimum(prefix):
                    digit=live[0];node.assign(_edit_run(bytes((digit,)),node.page_child(digit)))
            if node.row[0]=='run':
                child=node.run_child()
                # The tail of an unchanged canonical run is already a
                # non-run boundary. Splitting/concatenating that prefix does
                # not consume its arbitrary leaf value. Authenticate it on
                # actual traversal; full snapshot audit remains explicit.
                if child.row is None and child.below_run and not child.dirty:continue
                row=child.load(self.root)
                if row[0]=='empty':node.assign(_EditNode.empty())
                elif row[0]=='run':node.assign(_edit_run(node.row[1]+row[1],child.run_child()))
                if node.row[0]=='run' and len(node.row[1])>MAX_DEPTH:raise ValueError('definition index run exceeds key boundary')
        with durable_objects(self.root):
            stack=[(root,False)]
            while stack:
                node,ready=stack.pop()
                if not node.dirty:continue
                if not ready:
                    stack.append((node,True))
                    if node.row[0]=='run':stack.append((node.run_child(),False))
                    elif node.row[0]=='page':stack.extend((child,False) for child in node.children.values())
                    continue
                kind=node.row[0]
                if kind=='empty':value={'empty':True}
                elif kind=='leaf':value={'key':node.row[1],'value':node.row[2]}
                elif kind=='run':value={'run':''.join(format(n,'x') for n in node.row[1]),'next':node.run_child().identity}
                else:value={'page':node.page_bytes()}
                descriptor=_put(self.root,value);node.identity=descriptor['sha256'];node.size=descriptor['size'];node.dirty=False
        return OwnerIndex(self.root,{'sha256':root.identity,'size':root.size,'format':SOURCE_FORMAT if self.typed else FORMAT,**({'domain':self.domain} if self.typed else {})})


class _EditNode:
    """Compact transient overlay for touched nodes of the existing key trie."""
    __slots__=('identity','size','row','children','child','dirty','below_run')
    def __init__(self,identity=None,size=None,*,row=None,children=None,child=None,below_run=False):
        self.identity,self.size,self.row=identity,size,row
        self.children={} if children is None else children
        self.child=child;self.dirty=identity is None;self.below_run=below_run
    def load(self,root):
        if self.row is None:
            self.row=_node(root,self.identity,size=self.size)
            if self.row[0]=='page' and not self.row[2]:raise ValueError('legacy node wire requires explicit index migration')
        if self.below_run and self.row[0]=='run':raise ValueError('noncanonical definition index run')
        return self.row
    def assign(self,other):
        self.identity,self.size,self.row=other.identity,other.size,other.row
        self.children,self.child=other.children,other.child;self.dirty=True;self.below_run=other.below_run
    def run_child(self):
        if self.child is None:self.child=_EditNode(self.row[2],below_run=True)
        return self.child
    def page_child(self,digit):
        if digit not in self.children:self.children[digit]=_EditNode(page_child(self.row[1],digit))
        return self.children[digit]
    def page_identity(self,digit):
        child=self.children.get(digit)
        return child.identity if child is not None else page_child(self.row[1],digit)
    def page_bytes(self):
        return Page([self.children[n].identity if n in self.children else page_child(self.row[1],n) for n in range(16)])
    def page_empty(self,digit):
        child=self.children.get(digit)
        return child.is_empty() if child is not None else self.row[1].startswith(EMPTY_DIGEST,digit*32)
    def is_empty(self):
        return self.identity==EMPTY or self.row is not None and self.row[0]=='empty'
    @classmethod
    def empty(cls):return cls(row=('empty',))
    @classmethod
    def leaf(cls,key,value):return cls(row=('leaf',key,value))
    @classmethod
    def page(cls,children):return cls(row=('page',Page([EMPTY]*16)),children=children)


def _edit_run(prefix,child):
    if not prefix:return child
    prefix=bytes(prefix)
    if child.row is not None and child.row[0]=='run':
        prefix+=child.row[1];child=child.run_child()
    return _EditNode(row=('run',prefix,None),child=child)


def _edit_suffix(prefix,depth,child,*,minimum=DIRECTORY_DEPTH):
    directory=min(len(prefix),max(0,minimum-depth))
    child=_edit_run(prefix[directory:],child)
    for digit in reversed(prefix[:directory]):child=_EditNode.page({digit:child})
    return child
