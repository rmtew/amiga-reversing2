"""Shared prefix-free UTF-8 routing for durable definition indexes."""

from amiga_reversing.tools import definition_checkpoint as dc

_EMPTY = {"empty": True}
EMPTY = dc.sha(dc.canonical(_EMPTY))
EMPTY_PAGE = EMPTY * 16
MAX_DEPTH = (9 * 4096 + 4) // 4


def _route(key):
    if not isinstance(key, str):
        raise ValueError("index key must be a string")
    encoded = key.encode("utf-8")
    if len(encoded) > 4096:
        raise ValueError("definition index key exceeds 4096 UTF-8 bytes")
    # Introduce each byte with 1; end with 0, then pad the final nibble.
    # Prefix-free keys stay distinct, including empty, NUL and UTF-8 keys.
    digits = bytearray()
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
    return bytes(digits)


def _digits(key):
    """Historical tuple interface for read-only codecs and fixtures."""
    return tuple(_route(key))
