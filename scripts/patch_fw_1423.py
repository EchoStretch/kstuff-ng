#!/usr/bin/env python3
"""Make SDK-linked ELF payloads accept PS5 firmware 14.00-14.10-14.20-14.22-14.23-14.40-14.42.

SDK releases up to v0.50 (2026-11-19) know firmwares up to 14.22 and compile
the tail of the CRT firmware switch as:

    cmp ebx, 0x14200000; je common
    cmp ebx, 0x14220000; je common   (81 fb 00 00 22 14 0f 84)
    jmp unsupported

On a 14.23 console __kernel_init() falls into the default arm (-ENOSYS) and
the payload dies before main().  Rewriting 0x14220000 to 0x14230000 would drop
14.22, so replace the 14.20/14.22 tail with a masked check that keeps 14.20,
14.22, 14.23, 14.40 and 14.42 on the common path:

    mov eax, ebx
    and eax, 0xff9cffff
    cmp eax, 0x14000000
    je common
    jmp unsupported

SDK master already contains `case 0x14230000`; such ELFs are accepted as-is.
Existing ELFs patched the old way (0x14230000) are converted too, so the
script is idempotent.

Usage: patch_fw_1423.py FILE [FILE...]
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

# cmp ebx, 0x14200000; je rel32  (SDK v0.50 firmware switch tail)
CMP_1420_JE = bytes.fromhex("81fb000020140f84")
# Already converted tail signature (mov eax,ebx; and eax,0xff9cffff; cmp eax,0x14000000)
NEW_SIG = bytes.fromhex("89d825ffff9cff3d00000014")
# Original or old-patched second compare: cmp ebx, 0x14220000 / 0x14230000
CMP_14XX_PREFIX = bytes.fromhex("81fb0000")
JE = bytes.fromhex("0f84")
JMP = 0xE9
LE32_1423 = bytes.fromhex("00002314")
LE32_1440 = bytes.fromhex("00004014")
LE32_1442 = bytes.fromhex("00004214")


def _has_native_1423(data: bytes) -> bool:
    """True when the linked CRT already knows 14.23, 14.40 or 14.42."""
    for le32 in (LE32_1423, LE32_1440, LE32_1442):
        idx = 0
        while True:
            pos = data.find(le32, idx)
            if pos < 0:
                break
            # 81 /7 id (cmp r/m32, imm32) or 3d id (cmp eax, imm32), followed by a jcc.
            is_cmp = ((pos >= 2 and data[pos - 2] == 0x81 and 0xF8 <= data[pos - 1] <= 0xFF)
                      or (pos >= 1 and data[pos - 1] == 0x3D))
            if (is_cmp and pos + 6 <= len(data) and data[pos + 4] == 0x0F
                    and data[pos + 5] in (0x84, 0x85)):
                return True
            idx = pos + 1
    return False


def _encode_mask_tail(start: int, target: int, default: int) -> bytes:
    new = bytearray()
    new += bytes.fromhex("89d8")          # mov eax, ebx
    new += bytes.fromhex("25ffff9cff")    # and eax, 0xff9cffff
    new += bytes.fromhex("3d00000014")    # cmp eax, 0x14000000
    je_at = start + len(new)
    new += JE + struct.pack("<i", target - (je_at + 6))
    jmp_at = start + len(new)
    new += bytes([JMP]) + struct.pack("<i", default - (jmp_at + 5))
    if len(new) > 29:
        raise ValueError("patched tail does not fit the original 29-byte window")
    new += b"\x90" * (29 - len(new))
    return bytes(new)


def patch_file(path: Path) -> tuple[int, int, bool]:
    data = bytearray(path.read_bytes())
    already = data.count(NEW_SIG)
    patched = 0
    idx = 0
    while True:
        start = data.find(CMP_1420_JE, idx)
        if start < 0:
            break
        # The fixed window is:
        #   +0  cmp ebx, 0x14200000       (6)
        #   +6  je common                 (6)
        #   +12 cmp ebx, 0x14220000/1423  (6)
        #   +18 je common                 (6)
        #   +24 jmp unsupported           (5)
        end = start + 29
        if end > len(data):
            break
        if data[start + 12:start + 16] != CMP_14XX_PREFIX:
            idx = start + 1
            continue
        if data[start + 16:start + 18] not in (b"\x22\x14", b"\x23\x14"):
            idx = start + 1
            continue
        if data[start + 18:start + 20] != JE or data[start + 24] != JMP:
            idx = start + 1
            continue
        rel1 = struct.unpack_from("<i", data, start + 8)[0]
        rel2 = struct.unpack_from("<i", data, start + 20)[0]
        rel3 = struct.unpack_from("<i", data, start + 25)[0]
        target1 = start + 12 + rel1
        target2 = start + 24 + rel2
        default = start + 29 + rel3
        if target1 != target2:
            idx = start + 1
            continue
        data[start:end] = _encode_mask_tail(start, target1, default)
        patched += 1
        idx = end
    native = patched == 0 and already == 0 and _has_native_1423(bytes(data))
    if patched == 0 and already == 0 and not native:
        raise ValueError(f"firmware switch pattern not found in {path}")
    if patched:
        path.write_bytes(data)
    return patched, already, native


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    rc = 0
    for arg in argv[1:]:
        path = Path(arg)
        try:
            patched, already, native = patch_file(path)
        except (OSError, ValueError) as exc:
            print(f"[-] {path}: {exc}", file=sys.stderr)
            rc = 1
            continue
        if patched:
            print(f"[+] patched {patched} site(s) for 14.00/14.10/14.20/14.22/14.23/14.40/14.42 in {path}")
        elif already:
            print(f"[=] already patched ({already} site(s)): {path}")
        else:
            print(f"[=] native 14.23/14.40/14.42 firmware switch present: {path}")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
