"""Fixed four-bit durable key pages, independent of unrelated bindings.

Routing is the same prefix-free UTF-8 sequence as binary v1, packed four bits
per page. Sixteen child content IDs occupy one contiguous fixed-width string;
only the selected ID is sliced on lookup. No sibling definitions are loaded.
Old formats are read-only migration inputs, never alternative writers.
"""

import re
from collections.abc import Mapping

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_components import _put as _store
from amiga_reversing.tools.definition_components import durable_objects

FORMAT = "definition-key-page-v1"
BINARY_FORMAT = "definition-key-path-v1"
_EMPTY = {"empty": True}
EMPTY = dc.sha(dc.canonical(_EMPTY))
EMPTY_PAGE = EMPTY * 16
_PAGE = re.compile(r"[0-9a-f]{1024}\Z")
MAX_DEPTH = (9 * 4096 + 4) // 4


def _digits(key):
    if not isinstance(key, str):
        raise ValueError("index key must be a string")
    encoded = key.encode("utf-8")
    if len(encoded) > 4096:
        raise ValueError("definition index key exceeds 4096 UTF-8 bytes")
    # Introduce each byte with 1; end with 0, then pad the final nibble.
    # Prefix-free keys stay distinct, including empty, NUL and UTF-8 keys.
    digits = []
    pending = bits = 0
    for byte in encoded:
        pending = (pending << 9) | 0x100 | byte
        bits += 9
        while bits >= 4:
            bits -= 4
            digits.append((pending >> bits) & 15)
        pending &= (1 << bits) - 1
    pending <<= 1
    bits += 1
    if bits >= 4:
        bits -= 4
        digits.append((pending >> bits) & 15)
        pending &= (1 << bits) - 1
    if bits:
        digits.append(pending << (4 - bits))
    return tuple(digits)


def _put(root, value):
    return _store(root, value, category="index")


def _node(root, identity, *, size=None):
    if not isinstance(identity, str) or re.fullmatch(r"[0-9a-f]{64}", identity) is None:
        raise ValueError("invalid definition index identity")
    raw = resources.read(
        root / "objects" / (identity + ".json"),
        sha256=identity,
        size=size,
        category="index",
    )
    frame = resources.current()
    cache = getattr(frame, "index_nodes", None) if frame else None
    if cache is None and frame is not None:
        cache = frame.index_nodes = {}
    # A content ID authenticates bytes, not the codec allowed to consume them.
    # Migration readers share the frame but never each other's parsed nodes.
    cache_key = (FORMAT, identity)
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    value = resources.parse_object(raw)
    if isinstance(value, dict) and set(value) == {"empty"} and value["empty"] is True:
        result = ("empty",)
    elif (
        isinstance(value, dict)
        and set(value) == {"page"}
        and isinstance(value["page"], str)
        and _PAGE.fullmatch(value["page"])
    ):
        result = ("page", value["page"])
    elif (
        isinstance(value, dict)
        and set(value) == {"key", "value"}
        and isinstance(value["key"], str)
    ):
        result = ("leaf", value["key"], resources.freeze(value["value"]))
    else:
        raise ValueError("invalid definition key-page node")
    if cache is not None:
        cache[cache_key] = result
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
        format = descriptor.get("format")
        if format == BINARY_FORMAT:
            from amiga_reversing.tools.definition_binary_index import BinaryOwnerIndex

            self.legacy = BinaryOwnerIndex(root, descriptor)
        elif format is None and "format" not in descriptor:
            from amiga_reversing.tools.definition_legacy_index import LegacyOwnerIndex

            self.legacy = LegacyOwnerIndex(root, descriptor)
        elif format != FORMAT:
            raise ValueError("incompatible definition index format")

    def __getitem__(self, key):
        if self.legacy is not None:
            return self.legacy[key]
        digits = _digits(key)
        identity = self.descriptor["sha256"]
        for depth in range(len(digits) + 1):
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if depth == 0 else None,
            )
            if row[0] == "empty":
                raise KeyError(key)
            if row[0] == "leaf":
                if depth != len(digits) or row[1] != key:
                    raise ValueError("key-page leaf has wrong ownership")
                return row[2]
            if depth == len(digits):
                raise ValueError("index path exceeds key boundary")
            at = digits[depth] * 64
            identity = row[1][at : at + 64]
        raise AssertionError("unreachable key page")

    def __iter__(self):
        if self.legacy is not None:
            yield from self.legacy
            return
        stack, prefix, has_empty = [(self.descriptor["sha256"], None)], [], False
        while stack:
            identity, digit = stack.pop()
            if identity is None:
                prefix.pop()
                continue
            if digit is not None:
                prefix.append(digit)
                stack.append((None, None))
            row = _node(
                self.root,
                identity,
                size=self.descriptor["size"] if not prefix else None,
            )
            if row[0] == "empty":
                continue
            if row[0] == "leaf":
                if _digits(row[1]) != tuple(prefix):
                    raise ValueError("key-page leaf has wrong ownership")
                yield row[1]
            else:
                if len(prefix) >= MAX_DEPTH:
                    raise ValueError("definition index key exceeds inventory bound")
                for direction in range(15, -1, -1):
                    child = row[1][direction * 64 : (direction + 1) * 64]
                    if child == EMPTY:
                        has_empty = True
                    else:
                        stack.append((child, direction))
        if has_empty:
            _node(self.root, EMPTY)

    def __len__(self):
        return sum(1 for _ in self)

    def __deepcopy__(self, memo):
        return dict(self)

    def __eq__(self, other):
        return isinstance(other, Mapping) and dict(self) == dict(other)

    @classmethod
    def create(cls, root, items):
        with durable_objects(root):
            empty = _put(root, _EMPTY)
            tree = {}
            for key, value in items.items():
                node = tree
                for digit in _digits(key):
                    node = node.setdefault(digit, {})
                node["leaf"] = (key, value)
            stack, complete = [(tree, False)], {}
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
                            "page": "".join(
                                complete[id(node[d])]["sha256"] if d in node else EMPTY
                                for d in range(16)
                            )
                        },
                    )
                else:
                    stack.append((node, True))
                    stack.extend((child, False) for child in node.values())
            descriptor = {**complete[id(tree)], "format": FORMAT}
        return cls(root, descriptor)

    def with_value(self, key, value):
        if self.legacy is not None:
            raise ValueError("legacy definition index requires explicit migration")
        with durable_objects(self.root):
            digits, path = _digits(key), []
            identity = self.descriptor["sha256"]
            for depth, digit in enumerate(digits):
                row = _node(
                    self.root,
                    identity,
                    size=self.descriptor["size"] if depth == 0 else None,
                )
                if row[0] == "empty":
                    page = EMPTY_PAGE
                elif row[0] == "page":
                    page = row[1]
                else:
                    raise ValueError("key-page leaf precedes key boundary")
                path.append((digit, page))
                at = digit * 64
                identity = page[at : at + 64]
            last = _node(self.root, identity)
            if last[0] not in ("empty", "leaf") or last[0] == "leaf" and last[1] != key:
                raise ValueError("key-page leaf has wrong ownership")
            descriptor = _put(self.root, {"key": key, "value": value})
            for digit, page in reversed(path):
                at = digit * 64
                descriptor = _put(
                    self.root,
                    {"page": page[:at] + descriptor["sha256"] + page[at + 64 :]},
                )
            descriptor = {**descriptor, "format": FORMAT}
        return OwnerIndex(self.root, descriptor)
