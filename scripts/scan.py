"""Byte searches that the commands share."""

import re
import struct

from .sources import ADDRESS_LIMIT

WINDOW = 1 << 16


def occurrences(data, needle, start=0, end=None):
    """Offsets of every match, overlapping ones included."""
    end = len(data) if end is None else end
    while (start := data.find(needle, start, end)) >= 0:
        yield start
        start += 1


def pattern_bytes(text):
    tokens = text.split()
    if not tokens or any(not re.fullmatch(r"[0-9a-fA-F]{2}|\?\?", token) for token in tokens):
        raise ValueError("Patterns use space-separated byte pairs and ?? wildcards")
    if all(token == "??" for token in tokens):
        raise ValueError("A byte pattern must contain at least one exact byte")
    return b"".join(b"." if token == "??" else re.escape(bytes.fromhex(token)) for token in tokens)


def calls_into(data, low, high, start_va, floor, ceiling):
    """Yield (site VA, destination VA) for E8 rel32 calls into [floor, ceiling), before boundary checks."""
    base = start_va - low
    for window in range(low, high - 4, WINDOW):
        stop = min(window + WINDOW, high - 4)
        # In a 64 KiB window the third displacement byte ranges over only a few values, even
        # for a large destination range. Look ahead so an E8 inside a displacement is tried too.
        first = (floor - (base + stop - 1 + 5)) >> 16
        last = (ceiling - 1 - (base + window + 5)) >> 16
        allowed = bytes(n & 0xFF for n in range(first, last + 1))
        pattern = re.compile(rb"\xe8(?=..[" + re.escape(allowed) + rb"])", re.DOTALL)
        for match in pattern.finditer(data, window, stop + 3):
            site = base + match.start()
            target = (site + 5 + struct.unpack_from("<i", data, match.start() + 1)[0]) % ADDRESS_LIMIT
            if floor <= target < ceiling:
                yield site, target


def rel32_fields(data, low, high, start_va, target, *, extra=0, modulus=ADDRESS_LIMIT):
    """Yield offsets of 32-bit relative fields in data[low:high] that refer to target.

    A field at offset f, loaded at va(f), refers to (va(f) + 4 + extra + stored) % modulus.
    Within one 64 KiB window of offsets the two upper bytes take at most two values.
    """
    signed = modulus == ADDRESS_LIMIT
    for window in range(low, high, WINDOW):
        stop = min(high, window + WINDOW)
        first = (target - (start_va + stop - 1 - low + 4 + extra)) % modulus
        uppers = set()
        for step in (0, stop - 1 - window):
            value = (first + step) % modulus
            if signed:
                value -= ADDRESS_LIMIT if value >> 63 else 0
                if not -(1 << 31) <= value < 1 << 31:
                    continue
            uppers.add(struct.pack("<i" if signed else "<I", value)[2:])
        limit = min(high, stop + 3)
        for upper in uppers:
            at = window + 2
            while (at := data.find(upper, at, limit)) >= 0:
                field = at - 2
                at += 1
                if field + 4 > high:
                    continue
                stored = struct.unpack_from("<i", data, field)[0]
                destination = (start_va + field - low + 4 + extra + stored) % modulus
                if destination == target:
                    yield field
