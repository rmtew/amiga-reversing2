"""Portable persistent key paths, with no unrelated bindings in lookup buckets.

A prefix-free UTF-8 key chooses one binary edge per encoded bit. Branches have
fixed arity and contain only child content IDs; the selected key determines the
amount of lookup work. Values remain ordinary JSON definitions. Old bucketed
roots are readable solely for explicit one-time migration.
"""

from collections.abc import Mapping

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_components import _put as _store
from amiga_reversing.tools.definition_components import durable_objects

FORMAT = "definition-key-path-v1"
_EMPTY = {"empty": True}
EMPTY = dc.sha(dc.canonical(_EMPTY))


def _bits(key):
    if not isinstance(key, str):
        raise ValueError("index key must be a string")
    # A 1 introduces each UTF-8 byte; 0 terminates the string. No digest
    # truncation, collision assumption or ambiguity between a key and prefix.
    encoded = key.encode("utf-8")
    if len(encoded) > 4096:
        raise ValueError("definition index key exceeds 4096 UTF-8 bytes")
    return tuple(
        bit
        for byte in encoded
        for bit in (1, *((byte >> shift) & 1 for shift in range(7, -1, -1)))
    ) + (0,)


def _put(root, value):
    return _store(root, value, category="index")


def _node(root, identity, *, size=None):
    if (
        not isinstance(identity, str)
        or len(identity) != 64
        or any(c not in "0123456789abcdef" for c in identity)
    ):
        raise ValueError("invalid definition index identity")
    path = root / "objects" / (identity + ".json")
    raw = resources.read(path, sha256=identity, size=size, category="index")
    frame = resources.current()
    # Tiny routing records are decoded once per operation into compact tuples.
    # Keep them out of the cross-revision source-page LRU: unrelated index
    # construction must not evict an admitted source page or change query work.
    cache = getattr(frame, "index_nodes", None) if frame else None
    if cache is None and frame is not None:
        cache = frame.index_nodes = {}
    if cache is not None and identity in cache:
        return cache[identity]
    value = resources.parse_object(raw)
    if isinstance(value, dict) and set(value) == {"empty"} and value["empty"] is True:
        result = ("empty",)
    elif (
        isinstance(value, dict)
        and set(value) == {"branch"}
        and isinstance(value["branch"], list)
        and len(value["branch"]) == 2
        and all(
            isinstance(s, str)
            and len(s) == 64
            and all(c in "0123456789abcdef" for c in s)
            for s in value["branch"]
        )
    ):
        result = ("branch", *value["branch"])
    elif (
        isinstance(value, dict)
        and set(value) == {"key", "value"}
        and isinstance(value["key"], str)
    ):
        result = ("leaf", value["key"], resources.freeze(value["value"]))
    else:
        raise ValueError("invalid definition key-path node")
    if cache is not None:
        cache[identity] = result
    return result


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
        if "format" in descriptor and descriptor["format"] != FORMAT:
            raise ValueError("incompatible definition index format")
        if descriptor.get("format") != FORMAT:
            from amiga_reversing.tools.definition_legacy_index import LegacyOwnerIndex

            self.legacy = LegacyOwnerIndex(root, descriptor)

    def __getitem__(self, key):
        if self.legacy is not None:
            return self.legacy[key]
        bits = _bits(key)
        identity = self.descriptor["sha256"]
        for depth in range(len(bits) + 1):
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if depth == 0 else None,
            )
            if row[0] == "empty":
                raise KeyError(key)
            if row[0] == "leaf":
                if depth != len(bits) or row[1] != key:
                    raise ValueError("key-path leaf has wrong ownership")
                return row[2]
            if depth == len(bits):
                raise ValueError("index path exceeds key boundary")
            identity = row[1 + bits[depth]]
        raise AssertionError("unreachable key path")

    def __iter__(self):
        if self.legacy is not None:
            yield from self.legacy
            return
        # One mutable path and explicit enter/leave events avoid copying an
        # ever-longer prefix tuple at every node during a full inventory.
        stack = [(self.descriptor["sha256"], None)]
        prefix = []
        has_empty = False
        while stack:
            identity, bit = stack.pop()
            if identity is None:
                prefix.pop()
                continue
            if bit is not None:
                prefix.append(bit)
                stack.append((None, None))
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if not prefix else None,
            )
            if row[0] == "empty":
                continue
            if row[0] == "leaf":
                if _bits(row[1]) != tuple(prefix):
                    raise ValueError("key-path leaf has wrong ownership")
                yield row[1]
            else:
                if len(prefix) > 9 * 4096:
                    raise ValueError("definition index key exceeds inventory bound")
                for direction in (1, 0):
                    child = row[1 + direction]
                    if child == EMPTY:
                        has_empty = True
                    else:
                        stack.append((child, direction))
        if has_empty:
            _node(self.root, EMPTY)  # Full inventory authenticates the nil object once.

    def __len__(self):
        return sum(1 for _ in self)

    def __deepcopy__(self, memo):
        return dict(self)

    def __eq__(self, other):
        return isinstance(other, Mapping) and dict(self) == dict(other)

    @classmethod
    def create(cls, root, items):
        empty = _put(root, _EMPTY)
        tree = {}
        for key, value in items.items():
            node = tree
            for bit in _bits(key):
                node = node.setdefault(bit, {})
            node["leaf"] = (key, value)
        # Iterative postorder avoids recursion limits for legitimate long IDs.
        stack = [(tree, False)]
        complete = {}
        while stack:
            node, visited = stack.pop()
            if "leaf" in node:
                key, value = node["leaf"]
                complete[id(node)] = _put(root, {"key": key, "value": value})
            elif not node:
                complete[id(node)] = empty
            elif visited:
                complete[id(node)] = _put(
                    root,
                    {
                        "branch": [
                            complete[id(node[b])]["sha256"]
                            if b in node
                            else empty["sha256"]
                            for b in (0, 1)
                        ]
                    },
                )
            else:
                stack.append((node, True))
                stack.extend((node[b], False) for b in (1, 0) if b in node)
        return cls(root, {**complete[id(tree)], "format": FORMAT})

    def with_value(self, key, value):
        with durable_objects(self.root):
            return self._updated(key, value)

    def _updated(self, key, value):
        if self.legacy is not None:
            raise ValueError("legacy definition index requires explicit migration")
        bits = _bits(key)
        path = []
        identity = self.descriptor["sha256"]
        for depth, bit in enumerate(bits):
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if depth == 0 else None,
            )
            if row[0] == "empty":
                children = [EMPTY, EMPTY]
            elif row[0] == "branch":
                children = list(row[1:])
            else:
                raise ValueError("key-path leaf precedes key boundary")
            path.append((bit, children))
            identity = children[bit]
        last = _node(self.root, identity)
        if last[0] not in ("empty", "leaf") or last[0] == "leaf" and last[1] != key:
            raise ValueError("key-path leaf has wrong ownership")
        descriptor = _put(self.root, {"key": key, "value": value})
        for bit, children in reversed(path):
            children[bit] = descriptor["sha256"]
            descriptor = _put(self.root, {"branch": children})
        return OwnerIndex(self.root, {**descriptor, "format": FORMAT})
