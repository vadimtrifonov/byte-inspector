"""Where functions begin and end.

Unwind data gives the answer for most functions: every entry that chains to one start belongs to that
function, wherever its bytes are. A function without unwind data gets an estimate, labelled with its evidence.
"""

import bisect
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass
from functools import cached_property, lru_cache

lazy import capstone as cs

from .scan import calls_into, occurrences
from .sources import ADDRESS_LIMIT

MAX_DECODE_BYTES = 1 << 20
CALL_CHECKS = 16
ENDINGS = {"ret", "retf", "jmp", "int3", "iretq", "ud2"}

VERIFIED = "verified"
NO_UNWIND = "no unwind data"
AFTER_GAP = "after undecodable bytes"
AFTER_UNREAD = "after unreadable bytes"
OVER_LIMIT = "function over 1 MiB"


@dataclass(frozen=True)
class Function:
    start: int
    pieces: tuple  # (begin VA, end VA) in address order
    estimated: tuple = ()  # the evidence for the start, when there is no unwind data


class Functions:
    def __init__(self, source):
        self.source = source

    @cached_property
    def lite(self):
        return cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)

    @cached_property
    def decoder(self):
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        md.detail = True
        return md

    # Unwind data

    @cached_property
    def fragments(self):
        """Start RVA -> indices of all unwind entries of that function, for functions with chained entries."""
        source = self.source
        entries, data, base = source.entries, source.data, source.base
        if not entries:
            return {}
        unwinds = [entry[2] for entry in entries]
        region = source.region_of(base + min(unwinds))
        if region is None or base + max(unwinds) + 4 > region.va + region.size:
            return self._fragments_by_chain()
        delta = region.offset - (region.va - base)
        end = region.offset + region.size
        by_begin = {entry[0]: index for index, entry in enumerate(entries)}
        parents = {}
        for index, unwind in enumerate(unwinds):
            at = unwind + delta
            if data[at] & 0x20:  # UNW_FLAG_CHAININFO
                at += (4 + data[at + 2] * 2 + 3) & ~3
                if at + 4 <= end:
                    parents[index] = struct.unpack_from("<I", data, at)[0]
        groups = defaultdict(list)
        for index in parents:
            root, steps = parents[index], 0
            while (parent := by_begin.get(root)) in parents and steps < 64:
                root, steps = parents[parent], steps + 1
            groups[root].append(index)
        for root, indices in groups.items():
            if root in by_begin:
                indices.append(by_begin[root])
            indices.sort()
        return dict(groups)

    def _fragments_by_chain(self):
        groups = defaultdict(set)
        for index, entry in enumerate(self.source.entries):
            try:
                chain = self.source.unwind_chain(entry)
            except ValueError:
                continue
            if len(chain) > 1:
                root = chain[-1][0]
                groups[root].add(index)
                position = bisect.bisect_left(self.source.starts, root)
                if position < len(self.source.starts) and self.source.starts[position] == root:
                    groups[root].add(position)
        return {root: sorted(indices) for root, indices in groups.items()}

    @lru_cache(maxsize=4096)
    def _root(self, entry):
        return self.source.unwind_chain(entry)[-1]

    def start(self, va):
        """The start of the function that unwind data places this address in, or None."""
        entry = self.source.owner(va)
        if entry is None:
            return None
        try:
            return self.source.base + self._root(entry)[0]
        except ValueError:
            return None

    @lru_cache(maxsize=1024)
    def function(self, va):
        source = self.source
        entry = source.owner(va)
        if entry is None:
            return self.estimate(va)
        root = self._root(entry)
        indices = self.fragments.get(root[0])
        ranges = sorted({root[:2], entry[:2], *(source.entries[i][:2] for i in indices or ())})
        pieces = []
        for begin, end in ranges:
            if pieces and pieces[-1][1] == begin:
                pieces[-1][1] = end
            else:
                pieces.append([begin, end])
        return Function(source.base + root[0], tuple((source.base + a, source.base + b) for a, b in pieces))

    def piece_start(self, va):
        """Where the piece of its function that unwind data places this address in begins, or None.

        A piece is a run of entries of one function with no gap between them.
        """
        source = self.source
        entry = source.owner(va)
        if entry is None:
            return None
        entries = source.entries
        index = bisect.bisect_right(source.starts, entry[0]) - 1
        try:
            root = self._root(entry)[0]
            while (
                index
                and entries[index - 1][1] == entries[index][0]
                and self._root(entries[index - 1])[0] == root
            ):
                index -= 1
        except ValueError:  # a chain that cannot be followed ends the run
            pass
        return source.base + entries[index][0]

    # Instruction boundaries

    @lru_cache(maxsize=128)
    def _decoded(self, begin, end):
        if end - begin > MAX_DECODE_BYTES:
            return [], begin, OVER_LIMIT
        # An unreadable page ends what decoding from the start can confirm; what precedes it stays confirmed.
        unread = self.source.unread_from(begin, end)
        readable = end if unread is None else unread
        starts, stop = [], begin
        if readable > begin:
            for va, size, _, _ in self.lite.disasm_lite(self.source.read(begin, readable - begin), begin):
                starts.append(va)
                stop = va + size
        return starts, stop, AFTER_GAP if unread is None or stop + 15 <= unread else AFTER_UNREAD

    def _span(self, va):
        entry = self.source.owner(va)
        return (self.source.base + entry[0], self.source.base + entry[1]) if entry else None

    def boundary(self, va):
        """How far an instruction start at this address is supported; None when it is inside an instruction."""
        span = self._span(va)
        if span is None:
            return NO_UNWIND
        starts, stop, reason = self._decoded(*span)
        if va >= stop:
            return reason
        index = bisect.bisect_left(starts, va)
        return VERIFIED if index < len(starts) and starts[index] == va else None

    def instruction_at(self, va, span=None):
        """The start of the instruction that holds this address, decoding from the start of its range."""
        span = span or self._span(va)
        if span is None:
            return None
        starts, stop, _ = self._decoded(*span)
        if not span[0] <= va < stop:
            return None
        return starts[bisect.bisect_right(starts, va) - 1]

    # Functions without unwind data

    def _verified_call(self, site):
        """Is the E8 at site the opcode of a direct call, possibly after instruction prefixes?"""
        start = self.instruction_at(site)
        if start is None:
            return False
        raw = self.source.read(start, site + 5 - start)
        ins = next(self.decoder.disasm(raw, start, count=1), None)
        if ins is None or ins.size != len(raw):
            return False
        return ins.group(cs.CS_GRP_CALL) and ins.imm_size == 4

    def estimate(self, va, *, require_call=False):
        """Estimate the function holding an address in a gap in the unwind data.

        A verified call gives a starting point even if an earlier decode would step over it.
        With require_call, return None for weaker estimates: a pointer can also refer to data.
        """
        source = self.source
        region = source.region_at(va)
        if not source.image:
            raise ValueError("No function data outside a module; give disasm an explicit --bytes")
        if not region.executable:
            raise ValueError("No function here: the address is not in a code section")
        base = source.base
        index = bisect.bisect_right(source.starts, va - base) - 1
        floor = max(region.va, base + source.entries[index][1] if index >= 0 else 0)
        following = base + source.entries[index + 1][0] if index + 1 < len(source.entries) else ADDRESS_LIMIT
        ceiling = min(region.va + region.size, following, floor + MAX_DECODE_BYTES)
        if not floor <= va < ceiling:
            raise ValueError(
                "No function data within 1 MiB before this address; give disasm an explicit --bytes"
            )
        sites, pointers = self._entries_into(floor, ceiling)

        def calls(target):
            return sum(self._verified_call(site) for site in sites[target][:CALL_CHECKS])

        targets = sorted(sites)
        index = bisect.bisect_right(targets, va)
        called = None
        for target in reversed(targets[:index]):
            if count := calls(target):
                called = target
                break
        if require_call and called is None:
            return None  # Don't decode a whole literal pool just to identify a string.
        ceiling = next((target for target in targets[index:] if calls(target)), ceiling)
        start, end = self._walk(va, floor, ceiling, called, pointers)
        if require_call and start != called:
            return None

        evidence = []
        if start == called:
            more = "at least " if len(sites[start]) > CALL_CHECKS else ""
            evidence.append(f"{more}{count} direct call{'s' if count != 1 else ''}")
        if pointers[start]:
            evidence.append(f"{pointers[start]} pointer{'s' if pointers[start] != 1 else ''}")
        return Function(start, ((start, end),), tuple(evidence or ["the preceding code only"]))

    def _walk(self, va, floor, ceiling, called, pointers):
        """Decode until a return or jump that no earlier branch jumps past.

        A stored pointer can mark a new entry at an instruction boundary, or restart the walk
        after undecodable bytes such as a jump table.
        """
        source = self.source
        begin = floor if called is None else called
        ordered = sorted(pointers)

        def stopped(begin):
            """Where decoding from `begin` stops before it gets to the address; None when it gets there."""
            stop = begin
            for address, size, _, _ in self.lite.disasm_lite(source.read(begin, ceiling - begin), begin):
                stop = address + size
                if stop > va:
                    return None
            return stop

        if (stop := stopped(begin)) is not None:
            index = bisect.bisect_right(ordered, va)
            if not index or ordered[index - 1] <= stop or stopped(ordered[index - 1]) is not None:
                raise ValueError(
                    "Cannot estimate a function: bytes before this address do not decode as code, "
                    "and no direct call or pointer shows a function start after them"
                )
            begin = ordered[index - 1]

        start = end = None
        ended, reach = True, 0
        for address, size, mnemonic, operands in self.lite.disasm_lite(
            source.read(begin, ceiling - begin), begin
        ):
            if address > va and (ended or (mnemonic == "int3" and reach <= address) or address in pointers):
                end = address
                break
            if ended:
                if mnemonic == "int3" or (mnemonic == "nop" and address not in (va, called)):
                    start = None
                    if address == va:
                        break
                    continue
                start, ended, reach = address, False, 0
            elif address in pointers:
                start, reach = address, 0
            if mnemonic[0] == "j" or mnemonic.startswith("loop"):
                try:
                    target = int(operands, 16)
                except ValueError:
                    target = None
                if target is not None and address < target < ceiling and target > reach:
                    index = bisect.bisect_right(ordered, address + size)
                    if index == len(ordered) or ordered[index] > target:
                        reach = target
            if mnemonic in ENDINGS and reach < address + size:
                ended = True
            end = address + size
        if start is None:
            raise ValueError("No function here: the address is in padding between functions")
        return start, end

    @lru_cache(maxsize=256)
    def _entries_into(self, floor, ceiling):
        """Call sites and stored pointers that refer into [floor, ceiling), by destination."""
        source = self.source
        data = source.data
        sites = defaultdict(list)
        for low, high in source.spans(executable=True):
            start_va = source.va_of_offset(low)
            for site, target in calls_into(data, low, high, start_va, floor, ceiling):
                sites[target].append(site)
        pointers = Counter()
        for block in range(floor >> 16, ((ceiling - 1) >> 16) + 1):
            prefix = struct.pack("<Q", block << 16)[2:]
            for region in source.regions:
                if region.executable:
                    continue
                for at in occurrences(data, prefix, region.offset + 2, region.offset + region.size):
                    target = struct.unpack_from("<Q", data, at - 2)[0]
                    if floor <= target < ceiling:
                        pointers[target] += 1
        return sites, pointers
