"""Independent old-page fixture encoding, never an operational writer."""

from amiga_reversing.tools.definition_components import _put
from amiga_reversing.tools.definition_key_encoding import EMPTY, _digits


def page_fixture(root, values):
    _put(root, {"empty": True}, category="index")
    tree = {}
    for key, value in values.items():
        node = tree
        for digit in _digits(key):
            node = node.setdefault(digit, {})
        node["leaf"] = (key, value)
    stack, complete = [(tree, False)], {}
    while stack:
        node, ready = stack.pop()
        if "leaf" in node:
            key, value = node["leaf"]
            row = {"key": key, "value": value}
        elif not node:
            row = {"empty": True}
        elif ready:
            row = {
                "page": "".join(
                    complete[id(node[n])]["sha256"] if n in node else EMPTY
                    for n in range(16)
                )
            }
        else:
            stack.append((node, True))
            stack.extend((child, False) for child in node.values())
            continue
        complete[id(node)] = _put(root, row, category="index")
    return {**complete[id(tree)], "format": "definition-key-page-v1"}
