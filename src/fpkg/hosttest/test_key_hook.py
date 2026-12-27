#!/usr/bin/env python3
"""Emulates reads of encrypted FPKGs on the real 14.00 and 14.40 A53 code.

The installer's own plans are applied by the real bootstrap worker, then stock
code, kstuff's caves and the key hook run in Unicorn.  The crypto engine is a
model that executes the queued commands, so this shows what gets queued, not
what the real engine does with it.

Run: make test-fpkg-key-hook
Environment: A53_DUMP_1400 and A53_DUMP_1440, the firmware's A53 ELF files.
"""
import os
import random
import re
import struct
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from unicorn import (UC_ARCH_ARM64, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                     UC_MODE_ARM, UC_PROT_ALL, UC_PROT_EXEC, UC_PROT_READ,
                     UC_PROT_WRITE, Uc)
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                 UC_ARM64_REG_SP, UC_ARM64_REG_X0,
                                 UC_ARM64_REG_X29)

HERE = Path(__file__).resolve().parent
BUILD = Path(sys.argv.pop(1)) if __name__ == "__main__" else None
DUMPS = {
    "14.00": os.environ.get("A53_DUMP_1400"),
    "14.40": os.environ.get("A53_DUMP_1440"),
}
K = {name: int(value, 0) for name, value in re.findall(
    r"#define FPKG_KEYTAB_(\w+)\s+(0x[0-9a-f]+|\d+)",
    (HERE.parents[2] / "include/fpkg-keytab.h").read_text())}

WRAPPER, HELPER, EXIT_VA = 0x04E5DF00, 0x04E5B960, 0x04E5DF28
HOOK_VA, QUEUE_SITE = 0x04E5DD08, 0x04E5BAF0
WORKER_VA, WORKER_CONFIG = 0x123608, 0x358
ARENA, DEV = 0x0426E100, 0x10000000
CTX = DEV + 0x16E0
STACK, RET = 0x11008000, 0x12000000
SP = STACK - 0x100
RX, RW = UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
M48, M64 = (1 << 48) - 1, (1 << 64) - 1
NOP = 0xD503201F

BASE = K["A53_BASE_HIGH"] << 32 | K["A53_BASE_LOW"]
TABLE = K["A53_BASE_LOW"] + K["OFFSET"]
IDS = [K["FIRST_ID"] + 2 * i for i in range(K["ENTRIES"])]
CMAC = K["CMAC_ID"]
PLAIN, NATIVE = (0xFF, 0xFE), (0x31, 0x32)
BUSY0, BUSY1 = 0x1000000, 0x2000000


def xts_decrypt(data_key, tweak_key, sector, data):
    tweak = struct.pack("<QQ", sector, 0)
    d = Cipher(algorithms.AES(data_key + tweak_key), modes.XTS(tweak)).decryptor()
    return d.update(data) + d.finalize()


def key_entry(data_key, tweak_key):
    return data_key[::-1] + bytes(16) + tweak_key[::-1] + bytes(16)


class Package:
    def __init__(self, n):
        r = random.Random(1000 + n)
        self.n, self.ids = n, (IDS[n], CMAC)
        self.keys = r.randbytes(16), r.randbytes(16)


class A53:
    """Queue 0 and the caves, with a model of the crypto engine."""

    def __init__(self, hooked=True):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        writable = (0x11F000, 0x124000, 0x125000, 0x6483000, 0x6484000, 0x6485000)
        self.code = []
        for va, data, memsize in SEGMENTS:
            size = (max(memsize, len(data)) + 0xFFF) & ~0xFFF
            self.uc.mem_map(va, size, RW if va in writable else RX)
            self.uc.mem_write(va, data)
            if va not in writable:
                self.code.append((va, size))
        for va, size in ((0x4269000, 0x1C000), (0x4468000, 0x1000),
                         (0x46B6000, 0xA000), (0x2000000, 0x40000), (DEV, 0x10000),
                         (STACK - 0x8000, 0x10000), (0, 0x1000)):
            self.uc.mem_map(va, size, RW)
        self.uc.mem_map(RET, 0x1000, RX)
        # Memory nothing initialises: the engine buffers and the code tail.
        noise = random.Random(1)
        self.uc.mem_write(0x46B6000, noise.randbytes(0xA000))
        self.uc.mem_write(HOOK_VA, noise.randbytes(WRAPPER - HOOK_VA))
        self.uc.mem_write(K["A53_BASE_VA"], struct.pack("<Q", BASE))
        # Stock set-up of the queue object, the arena and the eight queues.
        self.call(0x644B9DC, CTX, 12, 12, 4, 3, 2, 5, 0x18,
                  stack=struct.pack("<QQ", 0x3B, 0))
        # The other heap users are not configured, so this may end with its
        # final "heap full" check; the queue object is complete by then.
        self.call(0x6437F60, DEV)
        self.write32(STACK, 1)
        assert self.call(0x644BE98, CTX, STACK, ARENA, 0x645EF3C, 0x645EF6C) == 1
        self.slots = bytearray(random.Random(7).randbytes(0x8000))
        self.dram, self.zcn, self.log, self.code_writes = {}, {}, [], []
        for plan in PLANS if hooked else PLANS[:1]:
            assert self.run_worker(plan) == (0, 74, 74)
        self.move(self.tail >> 5)

    def read(self, va, size):
        return bytes(self.uc.mem_read(va, size))

    def read16(self, va):
        return int.from_bytes(self.read(va, 2), "little")

    def read32(self, va):
        return int.from_bytes(self.read(va, 4), "little")

    def write16(self, va, value):
        self.uc.mem_write(va, struct.pack("<H", value))

    def write32(self, va, value):
        self.uc.mem_write(va, struct.pack("<I", value))

    def patch(self, va, value):
        self.uc.mem_write(va, value)
        self.uc.ctl_flush_tb()

    def registers(self):
        ids = [UC_ARM64_REG_X0 + i for i in range(29)]
        ids += [UC_ARM64_REG_X29, UC_ARM64_REG_LR, UC_ARM64_REG_SP]
        return [self.uc.reg_read(i) for i in ids]

    def call(self, address, *args, stack=b""):
        sp = SP - 0x400
        self.uc.mem_write(sp, stack or bytes(16))
        self.uc.reg_write(UC_ARM64_REG_SP, sp)
        self.uc.reg_write(UC_ARM64_REG_LR, RET)
        for i, value in enumerate(args):
            self.uc.reg_write(UC_ARM64_REG_X0 + i, value)
        self.uc.emu_start(address, RET, count=2_000_000)
        assert self.uc.reg_read(UC_ARM64_REG_PC) == RET, "call did not return"
        return self.uc.reg_read(UC_ARM64_REG_X0)

    def run_worker(self, plan):
        """The real worker, with VAs used as they are and no table to restore.
        Returns (status, record, verified)."""
        request, response, context = STACK, STACK + 0x800, STACK + 0x900
        helper = STACK + 0x980
        body = struct.pack("<QII", 1, 0x464B4750, len(plan))
        body += b"".join(struct.pack("<QII", *record) for record in plan)
        self.uc.mem_write(WORKER_VA, WORKER)
        self.uc.mem_write(WORKER_VA + WORKER_CONFIG,
                          struct.pack("<QIIQ", len(body), 0, 0, helper))
        self.uc.mem_write(request, struct.pack("<IIQ", 0x28, 0x28 + len(body),
                                               0x01050030) + bytes(24) + body)
        self.uc.mem_write(helper, struct.pack("<II", 0x52800000, 0xD65F03C0))
        self.uc.mem_write(response, struct.pack("<II", 0, 0x28) + bytes(32))
        self.uc.mem_write(context, bytes(80))
        self.uc.mem_write(context + 40, struct.pack("<Q", request))
        self.uc.mem_write(context + 72, struct.pack("<Q", response))
        for va, size in self.code + [(STACK - 0x8000, 0x10000)]:
            self.uc.mem_protect(va, size, UC_PROT_ALL)
        self.code_writes = []
        hook = self.uc.hook_add(
            UC_HOOK_MEM_WRITE, lambda _uc, _kind, va, _size, value, _data:
            self.code_writes.append((va, value)), begin=0x4E00000, end=0x64FFFFF)
        assert self.call(WORKER_VA, context) & 0xFFFFFFFF == 0
        self.uc.hook_del(hook)
        for va, size in self.code:
            self.uc.mem_protect(va, size, RX)
        self.uc.mem_protect(STACK - 0x8000, 0x10000, RW)
        self.uc.ctl_flush_tb()
        counters = self.read32(response + 36)
        return tuple(counters >> shift & 0xFF for shift in (0, 8, 16))

    # Queue 0: free entries, commands put so far, byte offset of the next entry.
    free = property(lambda s: s.read16(CTX + 0x4C),
                    lambda s, v: s.write16(CTX + 0x4C, v))
    put = property(lambda s: s.read16(CTX + 0x12))
    tail = property(lambda s: s.read32(CTX + 0x54))

    def move(self, index, free=63):
        self.write32(CTX + 0x54, index * 32)
        self.write32(CTX + 0x44, self.read32(CTX + 0x58) + index * 32)
        self.free = free
        self.head = index - (63 - free) & 63

    def drain_queue1(self):
        self.write16(CTX + 0x6C, 63)

    def descriptor(self, index):
        ring = self.read32(CTX + 0x5C)
        return struct.unpack("<IIQQQ", self.read(ring + index * 32, 32))

    def tag_address(self, index):
        base = ARENA + index * 4 + self.read16(CTX + 0x22) * 16
        return base + (self.read16(CTX) - self.read16(CTX + 0x10)) * 2

    def tag(self, index):
        return self.read32(self.tag_address(index))

    @staticmethod
    def sram(address):
        for start, end, base in ((0x68000, 0x69000, 0x4400000),
                                 (0x69000, 0x85000, 0x4200000),
                                 (0xB6000, 0xC0000, 0x4600000)):
            if start <= address < end:
                return address + base
        raise AssertionError(f"engine address {address:#x} is not known SRAM")

    def add_package(self, package):
        self.dram[TABLE + 64 * package.n] = key_entry(*package.keys)

    def step(self, count=99):
        """Runs up to `count` queued commands of queue 0, in order."""
        end, done = self.tail >> 5, 0
        while self.head != end and done < count:
            command, size, src, dst, key = self.descriptor(self.head)
            engine = command >> 20 & 31
            src_type, dst_type = src >> 48 & 3, dst >> 48 & 3
            src, dst = src & M48, dst & M48
            assert self.tag(self.head) >> 31, "entry without a tag"
            if command >> 26 & 1:
                self.log.append(("wait",))
            elif engine == 10:
                assert dst_type == 1
                self.slots[dst:dst + size] = (
                    self.dram[src][:size] if src_type == 0
                    else self.read(self.sram(src), size))
                self.log.append(("load", dst // 32, size, src_type))
            elif engine == 5:
                self.zcn[dst] = self.dram[src]
                self.log.append(("copy", size))
            elif engine == 1:
                assert size == 0x10000 and dst_type == 3 and command >> 5 & 127 == 12
                at = key & 0xFFFFFFFF
                raw = bytes(self.slots[at:at + 64])
                sector = int.from_bytes(self.slots[:16], "little")
                self.zcn[dst] = xts_decrypt(raw[:16][::-1], raw[32:48][::-1],
                                            sector, self.dram[src])
                self.log.append(("xts", at // 32))
            else:
                raise AssertionError(hex(command))
            self.head = self.head + 1 & 63
            self.free += 1
            done += 1
        return done

    def read_block(self, ids, slot=0, sector=0x1234, buf=0x5000000000,
                   rid=0x111, form=0, resume=0):
        """One call of the wrapper, as a request handler makes it."""
        self.write32(CTX + 0x310, self.read32(CTX + 0x310) & ~0xFF | slot)
        self.uc.mem_write(SP, struct.pack(
            "<12Q", 0, 1, form, *ids, sector, 0x5000F00000, 0x1234, resume, 0, 0, 0))
        x = [0x1111111111111111 * (i % 15 + 1) + i & M64 for i in range(29)]
        x[0], x[2], x[3], x[4] = CTX, ARENA, 0xE0000000 | rid, 0xE8000000 | rid
        x[5], x[6], x[7] = 0xE3000000 | rid, buf | 1 << 48, 0x1234
        for i, value in enumerate(x):
            self.uc.reg_write(UC_ARM64_REG_X0 + i, value)
        self.uc.reg_write(UC_ARM64_REG_X29, STACK)
        self.uc.reg_write(UC_ARM64_REG_LR, RET)
        self.uc.reg_write(UC_ARM64_REG_SP, SP)
        self.uc.emu_start(WRAPPER, RET, count=200_000)
        r = self.registers()
        assert self.uc.reg_read(UC_ARM64_REG_PC) == RET
        assert r[19:30] == x[19:] + [STACK] and r[31] == SP, "callee-saved registers"
        return r[0] & 0xFFFFFFFF

    def memory(self):
        """All the memory a read may change, without the dead stack."""
        return {va: self.read(va, size) for va, size in (
            (0x4269000, 0x1C000), (0x4468000, 0x1000), (DEV, 0x10000),
            (0x46B6000, 0xA000), (0x6484000, 0x1000), (0x2000000, 0x40000))}

    def restore(self, memory):
        for va, data in memory.items():
            self.uc.mem_write(va, data)


class KeyHook(unittest.TestCase):
    def same_reads(self, old, new, cases):
        """The same result, registers and memory with and without the hook."""
        base = old.memory()
        for n, ids in enumerate(cases):
            states = ((63, 0),) if n % 7 else ((63, 0), (4, 0), (3, 0), (63, 16))
            for free, resume in states:
                seen = []
                for a53 in (old, new):
                    a53.restore(base)
                    a53.move(n % 64, free)
                    result = a53.read_block(ids, slot=n % 12, resume=resume)
                    seen.append((result, a53.registers()[1:8], a53.memory()))
                self.assertTrue(seen[0] == seen[1], f"{ids} free {free}")

    def test_installed_by_the_worker(self):
        a53 = A53()
        self.assertEqual(a53.read(HOOK_VA, len(IMAGE)), IMAGE)
        queue, mark = PLANS[1][63][2], PLANS[1][73][2]
        # The whole image first, then the two hook words, in this order.
        words = struct.unpack(f"<{len(IMAGE) // 4}I", IMAGE)
        self.assertEqual(a53.code_writes, [
            (HOOK_VA + 4 * i, word) for i, word in enumerate(words)] + [
            (QUEUE_SITE, queue), (EXIT_VA, mark)])
        # Loading again writes nothing; the plain plan refuses.
        self.assertEqual(a53.run_worker(PLANS[1]), (0, 74, 74))
        self.assertEqual(a53.code_writes, [])
        self.assertEqual(a53.run_worker(PLANS[0]), (3, 1, 0))
        self.assertEqual(a53.code_writes, [])

    def test_an_image_word_that_does_not_stick_is_never_connected(self):
        for word in (0, 17, 18, len(IMAGE) // 4 - 1):
            a53, va = A53(False), HOOK_VA + word * 4

            def drop_write(uc, _kind, _va, _size, _value, _data):
                if a53.code_writes and a53.code_writes[-1][0] == va:
                    uc.mem_write(va, struct.pack("<I", NOP))
            a53.uc.hook_add(UC_HOOK_MEM_READ, drop_write, begin=va, end=va + 3)
            self.assertEqual(a53.run_worker(PLANS[1]), (4, 2 + word, 2 + word))
            self.assertEqual([a for a, _ in a53.code_writes],
                             [HOOK_VA + 4 * i for i in range(word + 1)])

    def test_nothing_is_written_over_a_wrong_address_or_hook(self):
        for va, record in ((K["A53_BASE_VA"], 61), (K["A53_BASE_VA"] + 4, 62),
                           (QUEUE_SITE, 63), (EXIT_VA, 73)):
            a53 = A53(False)
            a53.patch(va, struct.pack("<I", a53.read32(va) ^ 0x100))
            self.assertEqual(a53.run_worker(PLANS[1]), (3, record, 0))
            self.assertEqual(a53.code_writes, [])

    def test_other_reads_are_untouched(self):
        outside = [(a, CMAC) for a in range(0x20F) if a not in IDS]
        self.assertIn((K["FIRST_ID"] - 2, CMAC), outside)
        self.assertIn((K["LAST_ID"] + 2, CMAC), outside)
        self.same_reads(A53(False), A53(), outside + [
            (a, 0x32) for a in range(0x20F)] + [
            (0xFF, x) for x in range(0x200)] + [
            (a, 0x55) for a in IDS] + [(0x7FF, 0x7FE), PLAIN])

    def test_wrong_buffer_address(self):
        """The read stays native, with its integrity check: nothing of ours."""
        rnd = random.Random(3)
        old, new = A53(False), A53()
        for base in [BASE ^ 1 << bit for bit in range(64)] + [
                0, M64, BASE & 0xFFFFFFFF, BASE >> 32] + [
                rnd.getrandbits(64) for _ in range(8)]:
            new.patch(K["A53_BASE_VA"], struct.pack("<Q", base))
            self.same_reads(old, new, [(IDS[0], CMAC), (IDS[-1], CMAC)])

    def test_commands_of_every_entry(self):
        a53 = A53()
        base = a53.memory()
        for n in range(K["ENTRIES"]):
            for index in range(64) if n in (0, K["ENTRIES"] - 1) else (n,):
                a53.restore(base)
                a53.move(index)
                put = a53.put
                self.assertEqual(a53.read_block((IDS[n], CMAC)), 0)
                self.assertEqual((a53.put - put & 0xFFFF, a53.free), (3, 60))
                self.assertEqual(a53.tail >> 5, index + 3 & 63)
                self.assertEqual(a53.read16(CTX + 0x318), a53.put - 1 & 0xFFFF)
                ring = [a53.descriptor(index + i & 63) for i in range(3)]
                self.assertEqual(ring[0], (0x00A00000, 0x40, 0x10019A00 + n * 0x40,
                                           0x00050000000001C0, 0))
                self.assertEqual(ring[1][0] >> 20 & 31, 10)
                self.assertEqual((ring[1][1], ring[1][3] & M48), (16, 0))
                self.assertEqual((ring[2][1], ring[2][4] & 0xFFFFFFFF), (0x10000, 0x1C0))
                self.assertEqual([a53.tag(index + i & 63) for i in range(3)],
                                 [0xE0000111, 0xE0000111, 0xE8000111])

    def test_interleaved(self):
        """Different keys, plaintext and native reads, random engine progress."""
        rnd = random.Random(5)
        total = Counter()
        native = random.Random(9).randbytes(16), random.Random(8).randbytes(16)
        for start in range(0, 64, 5):
            a53 = A53()
            a53.move(start)
            packages = [Package(n) for n in ((0, 23) if start % 2 else range(24))]
            for p in packages:
                a53.add_package(p)
            at = 0x2000 + NATIVE[0] * 32
            a53.slots[at:at + 64] = key_entry(*native)
            pending, put, made = [], a53.put, 0
            for i in range(90):
                kind = rnd.choice("EEEPN")
                body = random.Random(i).randbytes(0x40) * 0x400
                sector = rnd.getrandbits(20) | rnd.getrandbits(1) << 47
                buf, slot = 0x5000000000 + i * 0x10000, i % 12
                a53.dram[buf] = body
                if kind == "E":
                    p = rnd.choice(packages)
                    ids, want = p.ids, xts_decrypt(*p.keys, sector, body)
                elif kind == "P":
                    ids, want = PLAIN, body
                else:
                    ids, want = NATIVE, xts_decrypt(*native, sector, body)
                while True:
                    free, before = a53.free, a53.put
                    result = a53.read_block(ids, slot=slot, sector=sector, buf=buf)
                    self.assertEqual(a53.put - before & 0xFFFF, free - a53.free)
                    made += free - a53.free
                    if result == 0:
                        break
                    self.assertIn(result, (BUSY0, BUSY1))
                    self.assertEqual(a53.free, free)
                    a53.write16(CTX + 0x34, 0)
                    a53.step(rnd.randrange(1, 9))
                    a53.drain_queue1()
                    total["retry"] += 1
                last = a53.read16(CTX + 0x318 + 2 * slot)
                self.assertEqual(last, a53.put - 1 & 0xFFFF)
                pending.append((slot, last, want))
                total[kind] += 1
                # A buffer is used again only after its last read has finished.
                while len(pending) > (rnd.randrange(12) if len(pending) >= 11
                                      or not rnd.randrange(3) else 99):
                    slot, last, want = pending.pop(0)
                    queued = (a53.tail >> 5) - a53.head & 63
                    first = a53.put - queued & 0xFFFF
                    if last - first & 0x8000 == 0:
                        a53.step((last - first & 0xFFFF) + 1)
                    self.assertEqual(a53.zcn[slot << 16], want, f"start {start} read {i}")
                a53.drain_queue1()
            self.assertEqual(a53.put, put + made & 0xFFFF)
        self.assertGreater(min(total[k] for k in "EPN"), 100)

    def test_nearly_full(self):
        """Free 0 to 8, without and with all seven waits, queue 1 open and full."""
        for waits in (0, 7):
            for queue1 in (63, 4):
                for free in range(9):
                    a53 = A53()
                    a53.move(61, free)
                    if waits:
                        a53.write32(CTX + 0x458, 1)
                        for at, done, count, newest in ((0x26, 0x460, 1, 0x360),
                                                        (0x28, 0x46A, 2, 0x390),
                                                        (0x2C, 0x462, 4, 0x3F0)):
                            for i in range(count):
                                a53.write16(CTX + at + 2 * i, 0)
                                a53.write16(CTX + done + 2 * i, 0)
                                a53.write16(CTX + newest + 2 * i, 5)
                    a53.write16(CTX + 0x6C, queue1)
                    base, seen = a53.memory(), []
                    for ids in ((IDS[1], CMAC), NATIVE):
                        a53.restore(base)
                        put = a53.put
                        result = a53.read_block(ids)
                        used = a53.put - put & 0xFFFF
                        self.assertEqual(free - a53.free, used)
                        seen.append((result, a53.read16(CTX + 0x34), used))
                    (result, flags, used), native = seen
                    self.assertEqual((result, flags), native[:2])
                    self.assertEqual(result == 0, free >= 4 and queue1 > 4)
                    if result == 0:
                        self.assertEqual((used, native[2]), (4, 3) if waits else (3, 2))
                    else:
                        self.assertEqual(used, 0)

    def test_rejected_then_retried(self):
        a53 = A53()
        a, b = Package(0), Package(1)
        a53.add_package(a)
        a53.add_package(b)
        a53.move(62)
        body = a53.dram[0x5000000000] = random.Random(3).randbytes(0x10000)
        a53.write16(CTX + 0x6C, 4)
        before = a53.put, a53.tail, a53.free
        self.assertEqual(a53.read_block(a.ids), BUSY1)
        self.assertEqual((a53.put, a53.tail, a53.free), before)
        a53.write16(CTX + 0x34, 0)
        a53.drain_queue1()
        # Another key gets in between.
        self.assertEqual(a53.read_block(b.ids, slot=1), 0)
        self.assertEqual(a53.read_block(a.ids, slot=0), 0)
        a53.step()
        self.assertEqual(a53.zcn, {0: xts_decrypt(*a.keys, 0x1234, body),
                                   0x10000: xts_decrypt(*b.keys, 0x1234, body)})

    def test_engine_stops_until_the_ring_is_full(self):
        rnd = random.Random(11)
        most = 0
        for start in range(0, 64, 3):
            a53 = A53()
            a53.move(start)
            packages = [Package(n) for n in (0, 1, 22, 23)]
            for p in packages:
                a53.add_package(p)
            wanted = []

            def drive(count):
                for _ in range(count):
                    if not a53.step(1):
                        break
                    if a53.log[-1][0] in ("xts", "copy"):
                        self.assertEqual(a53.zcn[0], wanted.pop(0))
            for i in range(60):
                p, buf = rnd.choice(packages + [None]), 0x5000000000 + i * 0x10000
                body = a53.dram[buf] = bytes([i]) * 0x10000
                a53.drain_queue1()
                while result := a53.read_block(p.ids if p else PLAIN, sector=i, buf=buf):
                    self.assertEqual(result, BUSY0)
                    most = max(most, 63 - a53.free)
                    a53.write16(CTX + 0x34, 0)
                    drive(rnd.randrange(1, 4))
                wanted.append(xts_decrypt(*p.keys, i, body) if p else body)
            drive(99)
            self.assertEqual(wanted, [])
        self.assertGreaterEqual(most, 60)

    def test_resumed_after_the_decrypt(self):
        """Offset 16: the decrypt is queued already, only queue 1 was full."""
        for free in (63, 0):
            a53 = A53()
            a53.move(9, free)
            base, before, seen = a53.memory(), (a53.put, a53.tail), []
            for ids in ((IDS[2], CMAC), PLAIN):
                a53.restore(base)
                self.assertEqual(a53.read_block(ids, resume=16), 0)
                self.assertEqual((a53.put, a53.tail), before)
                seen.append(a53.memory())
            self.assertTrue(seen[0] == seen[1])

    def test_4k_form_is_refused_as_before(self):
        for hooked in (False, True):
            a53 = A53(hooked)
            put = a53.put
            self.assertEqual(a53.read_block((IDS[0], CMAC), form=1), 0x80000002)
            self.assertEqual(a53.put, put)

    def test_stock_error_scan(self):
        """0x0643d7a0 after an error of read A, with read B queued behind it."""
        for shared_tag in (False, True):
            a53 = A53()
            a53.move(0)
            a53.read_block((IDS[0], CMAC), slot=0, rid=0x111)
            a53.read_block((IDS[1], CMAC), slot=1, rid=0x222)
            if shared_tag:      # Why the copy must carry the read's own tag.
                for index in (0, 3):
                    a53.write32(a53.tag_address(index), 0xC0000000)
            a53.call(0x643D7A0, DEV, 0, 63, 0xE0000111)
            replaced = [a53.descriptor(i)[0] >> 26 & 1 for i in range(6)]
            self.assertEqual(replaced, [1, 1, 0, shared_tag, 0, 0])


MUTATIONS = {
    "copy not counted": (0x11000508, NOP),                  # add w8, w8, #1
    "tag of the copy": (0xA94013E1, 0xF94003E1),            # ldr x1, [sp]
    "engine slot": (0x12801E30, 0x12801E10),                # slot 15
    "x4 and x5 lost": (0xA94117E4, NOP),
    "odd index accepted": (0x37000150, NOP),
    "one entry too many": (0x7100BA1F, 0x7100C21F),         # cmp w16, #0x30
    "one entry too few": (0x7100BA1F, 0x7100B21F),          # cmp w16, #0x2c
    "address not compared": (0x540000A1, NOP),
    "address space": (0x52800023, 0x52800003),              # mov w3, #0
    "table offset": (0x91280042, 0x91290042),               # add x2, x2, #0xa40
    "integrity check kept": (0xB90023F0, NOP),
}


class Mutations(unittest.TestCase):
    def test_every_mutation_is_caught(self):
        global PLANS
        words = struct.unpack(f"<{len(IMAGE) // 4}I", IMAGE)
        plans = PLANS
        fast = [name for name in unittest.TestLoader().getTestCaseNames(KeyHook)
                if name not in ("test_interleaved", "test_installed_by_the_worker",
                                "test_an_image_word_that_does_not_stick_is_never_connected",
                                "test_nothing_is_written_over_a_wrong_address_or_hook",
                                "test_engine_stops_until_the_ring_is_full")]
        try:
            for name, (old, new) in MUTATIONS.items():
                self.assertEqual(words.count(old), 1, name)
                va = HOOK_VA + 4 * words.index(old)
                PLANS = [[(a, *(new if a == va else w for w in rest))
                          for a, *rest in plan] for plan in plans]
                result = unittest.TestResult()
                result.failfast = True
                unittest.TestSuite(map(KeyHook, fast)).run(result)
                self.assertFalse(result.wasSuccessful(), f"{name} was not caught")
        finally:
            PLANS = plans


def load_segments(path):
    blob = Path(path).read_bytes()
    phoff, = struct.unpack_from("<Q", blob, 32)
    count, = struct.unpack_from("<H", blob, 56)
    segments = []
    for i in range(count):
        kind, _, offset, va, _, size, memsize, _ = struct.unpack_from(
            "<IIQQQQQQ", blob, phoff + 56 * i)
        if kind == 1 and va:
            segments.append((va, blob[offset:offset + size], memsize))
    return segments


def load_plans():
    """The records of both runs of a first install."""
    out = subprocess.run([BUILD / "fpkg_install_test", "plans"], check=True,
                         capture_output=True, text=True).stdout
    plans = [[], []]
    for line in out.splitlines():
        run, *record = line.split()
        plans[int(run) - 1].append(tuple(int(x, 16) for x in record))
    assert [len(plan) for plan in plans] == [74] * 2
    return plans


def load_worker():
    """The worker image, resolving every address to itself: the emulator has
    neither the A53's page tables nor its secure monitor level."""
    image = bytearray((BUILD / "fpkg_bootstrap_worker.bin").read_bytes())
    resolve = struct.pack("<I", 0xF240053F)                 # tst x9, #3
    assert image.count(resolve) == 1
    at = image.index(resolve)
    image[at:at + 8] = struct.pack("<II", 0x2A1F03EF, 0xD65F03C0)
    return bytes(image)


if __name__ == "__main__":
    IMAGE = (BUILD / "fpkg_key_hook.bin").read_bytes()
    PLANS, WORKER = load_plans(), load_worker()
    good = True
    for version, dump in DUMPS.items():
        if not dump:
            print(f"{version}: SKIPPED, set A53_DUMP_{version.replace('.', '')}")
            continue
        print(f"{version}: {dump}", flush=True)
        SEGMENTS = load_segments(dump)
        good &= unittest.main(exit=False, verbosity=2).result.wasSuccessful()
    sys.exit(not good)
