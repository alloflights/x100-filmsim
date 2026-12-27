#!/usr/bin/env python3
"""
Self-test for X100 Live View 4-in-1 Film Simulation Hook v2.2.

Verifies:
1. TOML patch integrity: `original_hex` 100% matches `firmware/x100_211_payload.bin`.
2. Zero overlap with Still Hook v2 (`0x00a4aeb8`, `0x00a59804..0x00a59b03`).
3. Full 33.8 MB zero-external-reference proof for dead-function cave `0x009f4640..0x009f493f`.
4. ARM32 instruction-by-instruction simulation of `lv_filmsim_hook` v2.2 (`*(u32*)0x00ffe478`):
   - All `0..6` and `>=11` enum values pass through with 0 MMIO writes and exact return to 0x00a4a8f8.
   - `7=ACROS`, `8=CLASSIC_NEG`, `9=ETERNA`, `10=CLASSIC_CHROME` write exact 30/30 Live View ISP
     words (`0xfff21118..0xfff2112c`, `0xfff2115c..0xfff21198`, `0xfff21210..0xfff21214`,
     `0xfff2124c..0xfff21260`) matching `x100_custom_filmsims.json`.
   - AAPCS 8-byte stack alignment (`SP % 8 == 0`) checked on every instruction;
     all callee-saved & argument registers (`r0-r7, r12, lr, sp`) preserved verbatim.
"""

from __future__ import annotations

import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path("/Volumes/cqy/x100逆向")
WORK_DIR = ROOT / "x100_work"
PAYLOAD_PATH = ROOT / "firmware/x100_211_payload.bin"
FILMSIMS_JSON = WORK_DIR / "x100_custom_filmsims.json"
TOML_PATH = WORK_DIR / "x100_4filmsim_liveview_hook_v2.toml"

RAM_BASE = 0x00770000
PAY_START = 0x00108048
PAY_END = 0x0086D948

STILL_HOOK_SITE = 0x00A4AEB8
STILL_CAVE_START = 0x00A59804
STILL_CAVE_END = 0x00A59B04  # exclusive

UNLOCK_FN_VA = 0x00A4A8F8


def parse_toml(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    patches = []
    for blk in re.split(r"\[\[patch\]\]", text)[1:]:
        addr = int(re.search(r"address\s*=\s*(0x[0-9a-fA-F]+|\d+)", blk).group(1), 0)
        orig = bytes.fromhex(re.search(r'original_hex\s*=\s*"([^"]+)"', blk).group(1))
        patched = bytes.fromhex(re.search(r'patched_hex\s*=\s*"([^"]+)"', blk).group(1))
        at_ms = int(re.search(r"at_ms\s*=\s*(\d+)", blk).group(1))
        patches.append({"address": addr, "orig": orig, "patched": patched, "at_ms": at_ms})
    return patches


def verify_zero_refs(pay: bytes, cave_start: int, cave_end: int) -> None:
    img = pay[PAY_START:PAY_END]
    prev_w = struct.unpack_from("<I", img, cave_start - 4 - RAM_BASE)[0]
    assert (prev_w & 0xFFFF8000) == 0xE8BD8000 or prev_w == 0xE12FFF1E, (
        f"Previous word 0x{prev_w:08x} is not an unconditional return"
    )

    for off in range(0, len(img) - 3, 4):
        w = struct.unpack_from("<I", img, off)[0]
        if ((w >> 25) & 7) == 5:
            imm24 = w & 0xFFFFFF
            if imm24 & 0x800000:
                imm24 -= 0x1000000
            pc = RAM_BASE + off
            tgt = (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
            if cave_start <= tgt < cave_end and not (cave_start <= pc < cave_end):
                raise AssertionError(f"External B/BL from 0x{pc:08x} -> 0x{tgt:08x}")

    for off in range(0, len(pay) - 3, 4):
        v = struct.unpack_from("<I", pay, off)[0]
        if cave_start <= v < cave_end:
            raise AssertionError(f"32-bit pointer ref 0x{v:08x} at payload_off 0x{off:06x}")
    assert pay.find(struct.pack("<I", cave_start)) == -1, "Unaligned pointer ref to cave_start"

    for off in range(0, len(img) - 3, 4):
        w = struct.unpack_from("<I", img, off)[0]
        if (w & 0x0FF00000) == 0x03400000:
            hi = ((w >> 4) & 0xF000) | (w & 0xFFF)
            if (cave_start >> 16) <= hi <= (cave_end >> 16):
                rd = (w >> 12) & 0xF
                for back in range(1, 8):
                    if off - back * 4 < 0:
                        break
                    pw = struct.unpack_from("<I", img, off - back * 4)[0]
                    if (pw & 0x0FF00000) == 0x03000000 and ((pw >> 12) & 0xF) == rd:
                        lo = ((pw >> 4) & 0xF000) | (pw & 0xFFF)
                        tgt = (hi << 16) | lo
                        pc = RAM_BASE + off
                        if cave_start <= tgt < cave_end and not (cave_start <= pc < cave_end):
                            raise AssertionError(f"External MOVW/T at 0x{pc:08x} -> 0x{tgt:08x}")


def sim_arm32_hook(
    code_va: int,
    code_blob: bytes,
    ram_ffe478: int,
    init_sp: int = 0x01800000,
) -> tuple[dict[int, int], list[int], int]:
    """Minimal exact ARM32 emulator for lv_filmsim_hook v2.2 verifying every instruction & SP%8."""
    mem: dict[int, int] = {}
    for i in range(0, len(code_blob), 4):
        mem[code_va + i] = struct.unpack_from("<I", code_blob, i)[0]
    mem[0x00FFE478] = ram_ffe478 & 0xFFFFFFFF

    regs = [0x11110000 + i for i in range(16)]
    regs[0] = 2048  # ISP lock domain #2048
    regs[1] = 0x12345678  # saved lock token
    regs[13] = init_sp
    regs[14] = 0x00A4ADA4  # return address after BL
    regs[15] = code_va
    init_regs = list(regs)

    flag_n = flag_z = flag_c = flag_v = False
    mmio_writes: dict[int, int] = {}

    def cond_pass(cond: int) -> bool:
        if cond == 0xE:
            return True
        if cond == 0x0:
            return flag_z
        if cond == 0x1:
            return not flag_z
        if cond == 0x8:
            return flag_c and not flag_z  # HI (unsigned >)
        raise AssertionError(f"Unsupported cond 0x{cond:x}")

    steps = 0
    while regs[15] != UNLOCK_FN_VA:
        steps += 1
        assert steps < 500, "Simulation exceeded 500 instructions (possible infinite loop)"
        assert regs[13] % 8 == 0, f"AAPCS SP alignment violation: SP=0x{regs[13]:08x}"
        pc = regs[15]
        w = mem[pc]
        cond = (w >> 28) & 0xF
        regs[15] = (pc + 4) & 0xFFFFFFFF

        if not cond_pass(cond):
            continue

        # STMDB sp!, {reglist}
        if (w & 0x0FFF0000) == 0x092D0000:
            mask = w & 0xFFFF
            cnt = bin(mask).count("1")
            regs[13] -= cnt * 4
            addr = regs[13]
            for r in range(16):
                if mask & (1 << r):
                    mem[addr] = regs[r]
                    addr += 4
        # LDMIA sp!, {reglist}
        elif (w & 0x0FFF0000) == 0x08BD0000:
            mask = w & 0xFFFF
            addr = regs[13]
            for r in range(16):
                if mask & (1 << r):
                    regs[r] = mem[addr]
                    addr += 4
            regs[13] = addr
        # B / BL
        elif ((w >> 25) & 7) == 5:
            imm24 = w & 0xFFFFFF
            if imm24 & 0x800000:
                imm24 -= 0x1000000
            if w & (1 << 24):
                regs[14] = (pc + 4) & 0xFFFFFFFF
            regs[15] = (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
        # MOVW
        elif (w & 0x0FF00000) == 0x03000000:
            rd = (w >> 12) & 0xF
            imm16 = ((w >> 4) & 0xF000) | (w & 0xFFF)
            regs[rd] = imm16
        # MOVT
        elif (w & 0x0FF00000) == 0x03400000:
            rd = (w >> 12) & 0xF
            imm16 = ((w >> 4) & 0xF000) | (w & 0xFFF)
            regs[rd] = (regs[rd] & 0xFFFF) | (imm16 << 16)
        # MOV imm
        elif (w & 0x0FF00000) == 0x03A00000:
            rd = (w >> 12) & 0xF
            regs[rd] = w & 0xFF
        # CMP imm
        elif (w & 0x0FF00000) == 0x03500000:
            rn = (w >> 16) & 0xF
            a = regs[rn]
            b = w & 0xFF
            res32 = (a - b) & 0xFFFFFFFF
            flag_c = a >= b
            flag_z = res32 == 0
            flag_n = bool(res32 & 0x80000000)
        # SUB / SUBS imm
        elif (w & 0x0FE00000) == 0x02400000:
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            a = regs[rn]
            b = w & 0xFF
            res32 = (a - b) & 0xFFFFFFFF
            regs[rd] = res32
            if w & (1 << 20):
                flag_c = a >= b
                flag_z = res32 == 0
                flag_n = bool(res32 & 0x80000000)
        # ADD imm
        elif (w & 0x0FE00000) == 0x02800000:
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            regs[rd] = (regs[rn] + (w & 0xFF)) & 0xFFFFFFFF
        # ADD reg, LSL #imm
        elif (w & 0x0FE00070) == 0x00800000:
            rn = (w >> 16) & 0xF
            rd = (w >> 12) & 0xF
            rm = w & 0xF
            sh = (w >> 7) & 0x1F
            regs[rd] = (regs[rn] + ((regs[rm] << sh) & 0xFFFFFFFF)) & 0xFFFFFFFF
        # LDR pre-index imm
        elif (w & 0x0F500000) == 0x05100000:
            rn = (w >> 16) & 0xF
            rt = (w >> 12) & 0xF
            imm12 = w & 0xFFF
            addr = (regs[rn] + imm12) if (w & (1 << 23)) else (regs[rn] - imm12)
            regs[rt] = mem[addr & 0xFFFFFFFF]
        # LDR post-index imm
        elif (w & 0x0FF00000) == 0x04900000:
            rn = (w >> 16) & 0xF
            rt = (w >> 12) & 0xF
            imm12 = w & 0xFFF
            regs[rt] = mem[regs[rn]]
            regs[rn] = (regs[rn] + imm12) & 0xFFFFFFFF
        # STR post-index imm
        elif (w & 0x0FF00000) == 0x04800000:
            rn = (w >> 16) & 0xF
            rt = (w >> 12) & 0xF
            imm12 = w & 0xFFF
            addr = regs[rn]
            if 0xFFF00000 <= addr <= 0xFFFFFFFF:
                mmio_writes[addr] = regs[rt]
            else:
                mem[addr] = regs[rt]
            regs[rn] = (regs[rn] + imm12) & 0xFFFFFFFF
        else:
            raise AssertionError(f"Unsupported ARM32 opcode 0x{w:08x} at 0x{pc:08x}")

    # Verify all registers (r0-r14) restored verbatim upon reaching 0x00a4a8f8
    for r in range(15):
        assert regs[r] == init_regs[r], (
            f"Register r{r} clobbered: got 0x{regs[r]:08x}, expected 0x{init_regs[r]:08x}"
        )
    assert regs[13] % 8 == 0
    return mmio_writes, regs, steps


def main() -> int:
    pay = PAYLOAD_PATH.read_bytes()
    filmsims = json.loads(FILMSIMS_JSON.read_text(encoding="utf-8"))
    patches = parse_toml(TOML_PATH)
    assert len(patches) == 3, f"Expected 3 patches in TOML, got {len(patches)}"

    # 1. Verify original_hex and non-overlap with Still Hook v2
    cave_patch = None
    for p in patches:
        va = p["address"]
        sz = len(p["orig"])
        assert len(p["patched"]) == sz and p["at_ms"] == 4050
        po = PAY_START + (va - RAM_BASE)
        actual_orig = pay[po : po + sz]
        assert actual_orig == p["orig"], f"original_hex mismatch at 0x{va:08x}"
        assert not (va < STILL_CAVE_END and va + sz > STILL_CAVE_START), "Overlaps Still Hook v2 cave!"
        assert not (va <= STILL_HOOK_SITE < va + sz), "Overlaps Still Hook v2 site 0x00a4aeb8!"
        if sz == 0x300:
            cave_patch = p

    assert cave_patch is not None
    cave_va = cave_patch["address"]
    print(f"[PASS] TOML integrity & zero-overlap with Still Hook v2 (cave=0x{cave_va:08x}..0x{cave_va+0x2ff:08x})")

    # 2. Verify full 33.8 MB zero external references
    verify_zero_refs(pay, cave_va, cave_va + 0x300)
    print(f"[PASS] Full 33.8 MB zero-external-reference proof for 0x{cave_va:08x}..0x{cave_va+0x2ff:08x}")

    # 3. Verify 0..6 and >=11 passthrough cases (0 MMIO writes)
    passthrough_enums = [0, 1, 2, 3, 4, 5, 6, 11, 12, 0xFF, 0xFFFFFFFF]
    for ev in passthrough_enums:
        writes, _, _ = sim_arm32_hook(cave_va, cave_patch["patched"], ev)
        assert len(writes) == 0, f"enum 0x{ev:x}: expected 0 writes, got {len(writes)}"
    print(
        f"[PASS] {len(passthrough_enums)}/{len(passthrough_enums)} passthrough cases "
        f"(0..6, 11, 12, 0xff, 0xffffffff): 0 MMIO writes, SP%8==0, all regs preserved"
    )

    # 4. Verify 7/8/9/10 static BSS enum -> exact 30-word MMIO writes
    targets = [
        (7, "ACROS"),
        (8, "CLASSIC_NEG"),
        (9, "ETERNA"),
        (10, "CLASSIC_CHROME"),
    ]
    for ev, name in targets:
        writes, _, steps = sim_arm32_hook(cave_va, cave_patch["patched"], ev)
        e = filmsims[name]
        expected: dict[int, int] = {}
        for i, w in enumerate(e["0x400_matrix"]):
            expected[0xFFF21118 + 4 * i] = int(w) & 0xFFFFFFFF
        for i, w in enumerate(e["0x500_tone"]):
            expected[0xFFF2115C + 4 * i] = int(w) & 0xFFFFFFFF
        for i, w in enumerate(e["0x604_chroma"]):
            expected[0xFFF21210 + 4 * i] = int(w) & 0xFFFFFFFF
        for i, w in enumerate(e["0x640_bands"]):
            expected[0xFFF2124C + 4 * i] = int(w) & 0xFFFFFFFF

        assert len(writes) == 30, f"{name}: expected 30 writes, got {len(writes)}"
        assert writes == expected, f"{name}: MMIO writes mismatch!"
        if ev == 7:
            assert writes[0xFFF21210] == 0 and writes[0xFFF21214] == 0, "ACROS must keep B&W chroma=0"
        else:
            assert writes[0xFFF21210] != 0 and writes[0xFFF21214] != 0, f"{name} must unlock non-zero color chroma!"
        print(
            f"[PASS] enum {ev:2d} {name:15s}: 30/30 MMIO words exact match "
            f"(chroma=0x{writes[0xFFF21210]:08x},0x{writes[0xFFF21214]:08x}, steps={steps}, SP%8==0)"
        )

    print("\nALL LIVE VIEW HOOK V2.2 TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
