"""Content-addressed persistent owner map over existing component objects.

Bounded leaves and radix branches path-copy one key; no flat owner directory
is serialized under the writer lock. Keys/values remain portable JSON facts.
"""

import hashlib
from collections.abc import Mapping

from amiga_reversing.tools.definition_components import _put as _store
from amiga_reversing.tools.definition_components import _read


def _put(root, value):
    return _store(root, value, category="index")


LEAF = 16


class OwnerIndex(Mapping):
    def __init__(self, root, descriptor):
        self.root, self.descriptor = root, descriptor

    def _node(self, descriptor):
        node = _read(self.root, descriptor, category="index")
        if not isinstance(node, dict) or set(node) not in ({"leaf"}, {"children"}):
            raise ValueError("invalid owner index node")
        if "leaf" in node:
            rows = node["leaf"]
            if (
                not isinstance(rows, list)
                or len(rows) > LEAF
                or any(
                    not isinstance(row, list)
                    or len(row) != 2
                    or not isinstance(row[0], str)
                    for row in rows
                )
                or len({row[0] for row in rows}) != len(rows)
            ):
                raise ValueError("invalid owner index leaf")
        elif (
            not isinstance(node["children"], dict)
            or len(node["children"]) > 16
            or any(
                key not in "0123456789abcdef" or len(key) != 1
                for key in node["children"]
            )
        ):
            raise ValueError("invalid owner index branch")
        return node

    def __getitem__(self, key):
        digits = hashlib.sha256(key.encode()).hexdigest()
        descriptor = self.descriptor
        depth = 0
        while True:
            node = self._node(descriptor)
            if "leaf" in node:
                if len(node["leaf"]) > LEAF:
                    raise ValueError("oversized owner index leaf")
                for name, value in node["leaf"]:
                    if name == key:
                        return value
                raise KeyError(key)
            if depth >= len(digits):
                raise ValueError("owner index depth exceeds key identity")
            descriptor = node["children"].get(digits[depth])
            depth += 1
            if descriptor is None:
                raise KeyError(key)

    def __iter__(self):
        stack = [(self.descriptor, 0)]
        while stack:
            descriptor, depth = stack.pop()
            if depth > 64:
                raise ValueError("owner index depth exceeds key identity")
            node = self._node(descriptor)
            if "leaf" in node:
                for key, _ in node["leaf"]:
                    yield key
            else:
                stack.extend(
                    (child, depth + 1)
                    for child in reversed(list(node["children"].values()))
                )

    def __len__(self):
        return sum(1 for _ in self)

    def __deepcopy__(self, memo):
        return dict(self)

    def __eq__(self, other):
        return isinstance(other, Mapping) and dict(self) == dict(other)

    @classmethod
    def create(cls, root, items):
        def build(rows, depth):
            if len(rows) <= LEAF:
                return _put(root, {"leaf": sorted(rows)})
            if depth >= 64:
                raise ValueError("ambiguous owner index keys")
            buckets = {}
            for key, value in rows:
                buckets.setdefault(
                    hashlib.sha256(key.encode()).hexdigest()[depth], []
                ).append((key, value))
            return _put(
                root,
                {
                    "children": {
                        digit: build(values, depth + 1)
                        for digit, values in sorted(buckets.items())
                    }
                },
            )

        return cls(root, build(list(items.items()), 0))

    def with_value(self, key, value):
        digits = hashlib.sha256(key.encode()).hexdigest()

        def update(descriptor, depth):
            if depth > 64:
                raise ValueError("owner index depth exceeds key identity")
            node = self._node(descriptor)
            if "leaf" in node:
                rows = dict(node["leaf"])
                rows[key] = value
                if len(rows) <= LEAF:
                    return _put(self.root, {"leaf": sorted(rows.items())})

                def split(rows, at):
                    if len(rows) <= LEAF:
                        return _put(self.root, {"leaf": sorted(rows.items())})
                    if at >= 64:
                        raise ValueError("ambiguous owner index keys")
                    buckets = {}
                    for k, v in rows.items():
                        buckets.setdefault(
                            hashlib.sha256(k.encode()).hexdigest()[at], {}
                        )[k] = v
                    return _put(
                        self.root,
                        {
                            "children": {
                                d: split(r, at + 1) for d, r in sorted(buckets.items())
                            }
                        },
                    )

                return split(rows, depth)
            if depth >= 64:
                raise ValueError("owner index depth exceeds key identity")
            children = dict(node["children"])
            digit = digits[depth]
            children[digit] = (
                update(children[digit], depth + 1)
                if digit in children
                else _put(self.root, {"leaf": [(key, value)]})
            )
            return _put(self.root, {"children": children})

        return OwnerIndex(self.root, update(self.descriptor, 0))
