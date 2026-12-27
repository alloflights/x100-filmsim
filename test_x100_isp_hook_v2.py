#!/usr/bin/env python3
"""
test_x100_isp_hook_v2.py

Self-contained ARM32 static + execution verification suite for:
  `x100_work/x100_4filmsim_isp_hook_v2.toml`

Verifies:
  1. Byte-for-byte `original_hex` match against `firmware/x100_211_payload.bin`.
  2. Hook branch encoding (`0x00a4aeb8` -> `0x00a59804`) and executable `.text` placement
     (`0x00919c40 <= va < 0x00d7c900`).
  3. Full ARM32 execution trace of the actual machine code bytes:
     - AAPCS 8-byte stack alignment (`SP % 8 == 0`) asserted on EVERY instruction step.
     - Register preservation (`r0..r12`, `sp`, `lr`) and exact tail-call to `0x00a4a8f8`.
     - Stock FilmSims (`0=PROVIA`, `1=Velvia`, `2=ASTIA`, `3..5=SEPIA/other`), non-(-1) gate,
       and irrelevant dirty masks (`r4 & 0x78 == 0`) perform ZERO MMIO writes.
     - Custom FilmSims (`6=ACROS`, `7=CLASSIC_NEG`, `8=ETERNA`, `9=CLASSIC_CHROME`) write
       exactly 30 words whose addresses all lie strictly inside X100 v2.11 verified MMIO
       tables, with explicit assertion that `0xfff30648..0xfff30654` are NEVER written.
     - Every written MMIO value matches `x100_work/x100_custom_filmsims.json` 100%.
"""

from __future__ import annotations

import json
import pathlib
import re
import struct

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAYLOAD_PATH = ROOT / "firmware" / "x100_211_payload.bin"
JSON_PATH = ROOT / "x100_work" / "x100_custom_filmsims.json"
TOML_PATH = ROOT / "x100_work" / "x100_4filmsim_isp_hook_v2.toml"

BASE_VA = 0x00770000
BASE_OFF = 0x00108048
PART2_TEXT_START = 0x00919C40
PART2_TEXT_END = 0x00D7C900

HOOK_SITE_VA = 0x00A4AEB8
UNLOCK_FN_VA = 0x00A4A8F8
STATE_GATE_VA = 0x00FFE5EC
STATE_ID_VA = 0x00FFE5CC

# Ground-truth X100 v2.11 ISP MMIO register set extracted from isp_mmio_flush_a4adb0 tables
VALID_X100_MMIO = (
    {0xFFF30000}
    | {0xFFF30100 + 4 * i for i in range(32)}  # bit 0x200
    | {0xFFF30200 + 4 * i for i in range(4)}   # bit 0x04
    | {0xFFF30300 + 4 * i for i in range(3)}   # bit 0x08 (0x009149a4)
    | {0xFFF30400 + 4 * i for i in range(6)}   # bit 0x20 (0x0090ea38)
    | {0xFFF30500 + 4 * i for i in range(31)}  # bit 0x10 (0x0090ea68)
    | {0xFFF30600 + 4 * i for i in range(18)}  # bit 0x40 (0x0091461c: 0x600..0x644 ONLY!)
    | {0xFFF30700 + 4 * i for i in range(18)}  # bit 0x80 (0x0090e9a8)
)
FORBIDDEN_MMIO = {0xFFF30648, 0xFFF3064C, 0xFFF30650, 0xFFF30654}


def parse_toml_patches(path: pathlib.Path) -> list[dict]:
    txt = path.read_text(encoding="utf-8")
    blocks = txt.split("[[patch]]")[1:]
    patches = []
    for blk in blocks:
        addr_m = re.search(r"address\s*=\s*(\d+|0x[0-9a-fA-F]+)", blk)
        orig_m = re.search(r'original_hex\s*=\s*"([0-9a-fA-F]+)"', blk)
        pat_m = re.search(r'patched_hex\s*=\s*"([0-9a-fA-F]+)"', blk)
        at_m = re.search(r"at_ms\s*=\s*(\d+)", blk)
        assert addr_m and orig_m and pat_m and at_m, f"Malformed patch block:\n{blk}"
        addr = int(addr_m.group(1), 0)
        patches.append(
            {
                "address": addr,
                "original": bytes.fromhex(orig_m.group(1)),
                "patched": bytes.fromhex(pat_m.group(1)),
                "at_ms": int(at_m.group(1)),
            }
        )
    return patches


def ror32(val: int, rot: int) -> int:
    return ((val >> rot) | (val << (32 - rot))) & 0xFFFFFFFF


class MiniArm32Emu:
    """Minimal exact ARM32 interpreter covering all instructions emitted by hook v2."""

    def __init__(self, code_va: int, blob: bytes, state_gate: int, filmsim_id: int, r4_dirty: int):
        self.mem: dict[int, int] = {}
        for i in range(0, len(blob), 4):
            self.mem[code_va + i] = struct.unpack_from("<I", blob, i)[0]
        self.mem[STATE_GATE_VA] = state_gate & 0xFFFFFFFF
        self.mem[STATE_ID_VA] = filmsim_id & 0xFFFFFFFF

        # Initialize registers with sentinel patterns to verify exact preservation
        self.regs = [
            0x00000400,  # r0 (unlock arg0)
            0x00000001,  # r1 (unlock arg1)
            0x22222222,  # r2
            0x33333333,  # r3
            r4_dirty & 0xFFFFFFFF,  # r4 (dirty mask)
            0x55555555,  # r5
            0x66666666,  # r6
            0x77777777,  # r7
            0x88888888,  # r8
            0x99999999,  # r9
            0xAAAAAAAA,  # r10
            0xBBBBBBBB,  # r11
            0xCCCCCCCC,  # r12
            0x00F80000,  # sp (8-byte aligned!)
            HOOK_SITE_VA + 4,  # lr (0x00a4aebc)
            code_va,  # pc
        ]
        self.init_regs = list(self.regs)
        self.N = self.Z = self.C = self.V = 0
        self.mmio_writes: list[tuple[int, int]] = []
        self.steps = 0

    def cond_ok(self, cond: int) -> bool:
        if cond == 0xE:
            return True
        if cond == 0x0:
            return self.Z == 1
        if cond == 0x1:
            return self.Z == 0
        if cond == 0x8:
            return self.C == 1 and self.Z == 0
        raise NotImplementedError(f"Unsupported cond {cond:#x}")

    def run(self, max_steps: int = 500) -> int:
        while self.steps < max_steps:
            pc = self.regs[15]
            # Assert AAPCS 8-byte stack alignment at every single instruction
            assert self.regs[13] % 8 == 0, (
                f"AAPCS 8-byte SP alignment violated at PC=0x{pc:08x}: SP=0x{self.regs[13]:08x}"
            )
            if pc == UNLOCK_FN_VA:
                return pc

            insn = self.mem[pc]
            self.steps += 1
            cond = (insn >> 28) & 0xF
            next_pc = pc + 4

            if not self.cond_ok(cond):
                self.regs[15] = next_pc
                continue

            # B / BL
            if (insn & 0x0E000000) == 0x0A000000:
                imm24 = insn & 0x00FFFFFF
                if imm24 & 0x00800000:
                    imm24 -= 0x01000000
                if insn & 0x01000000:
                    self.regs[14] = next_pc
                self.regs[15] = (pc + 8 + (imm24 << 2)) & 0xFFFFFFFF
                continue

            # MOVW / MOVT
            if (insn & 0x0FB00000) == 0x03000000:
                rd = (insn >> 12) & 0xF
                imm16 = ((insn >> 4) & 0xF000) | (insn & 0xFFF)
                if insn & 0x00400000:  # movt
                    self.regs[rd] = (self.regs[rd] & 0xFFFF) | (imm16 << 16)
                else:  # movw
                    self.regs[rd] = imm16
                self.regs[15] = next_pc
                continue

            # STMDB sp! / LDMIA sp!
            if (insn & 0x0FFF0000) == 0x092D0000:
                mask = insn & 0xFFFF
                regs_list = [i for i in range(16) if (mask >> i) & 1]
                sp = self.regs[13] - 4 * len(regs_list)
                self.regs[13] = sp
                for idx, r in enumerate(regs_list):
                    self.mem[sp + 4 * idx] = self.regs[r]
                self.regs[15] = next_pc
                continue

            if (insn & 0x0FFF0000) == 0x08BD0000:
                mask = insn & 0xFFFF
                regs_list = [i for i in range(16) if (mask >> i) & 1]
                sp = self.regs[13]
                for idx, r in enumerate(regs_list):
                    self.regs[r] = self.mem[sp + 4 * idx]
                self.regs[13] = sp + 4 * len(regs_list)
                self.regs[15] = next_pc
                continue

            # Data processing immediate (TST, CMP, CMN, MOV, SUB, SUBS)
            if (insn & 0x0E000000) == 0x02000000:
                opc = (insn >> 21) & 0xF
                s = (insn >> 20) & 1
                rn = (insn >> 16) & 0xF
                rd = (insn >> 12) & 0xF
                imm = ror32(insn & 0xFF, ((insn >> 8) & 0xF) * 2)
                a = self.regs[rn]
                if opc == 0x8:  # TST
                    res = a & imm
                    self.N = (res >> 31) & 1
                    self.Z = int(res == 0)
                elif opc == 0xA:  # CMP
                    res = (a - imm) & 0xFFFFFFFF
                    self.N = (res >> 31) & 1
                    self.Z = int(res == 0)
                    self.C = int(a >= imm)
                elif opc == 0xB:  # CMN
                    full = a + imm
                    res = full & 0xFFFFFFFF
                    self.N = (res >> 31) & 1
                    self.Z = int(res == 0)
                    self.C = int(full > 0xFFFFFFFF)
                elif opc == 0xD:  # MOV
                    self.regs[rd] = imm
                elif opc == 0x2:  # SUB / SUBS
                    res = (a - imm) & 0xFFFFFFFF
                    self.regs[rd] = res
                    if s:
                        self.N = (res >> 31) & 1
                        self.Z = int(res == 0)
                        self.C = int(a >= imm)
                else:
                    raise NotImplementedError(f"Unsupported DP-imm opc={opc} at 0x{pc:08x}")
                self.regs[15] = next_pc
                continue

            # ADD rd, rn, rm, LSL #shift
            if (insn & 0x0FE00070) == 0x00800000:
                rn = (insn >> 16) & 0xF
                rd = (insn >> 12) & 0xF
                rm = insn & 0xF
                shift = (insn >> 7) & 0x1F
                self.regs[rd] = (self.regs[rn] + ((self.regs[rm] << shift) & 0xFFFFFFFF)) & 0xFFFFFFFF
                self.regs[15] = next_pc
                continue

            # LDR / STR immediate (pre-indexed U=1, or post-indexed U=1)
            if (insn & 0x0E000000) == 0x04000000:
                p = (insn >> 24) & 1
                u = (insn >> 23) & 1
                l = (insn >> 20) & 1
                rn = (insn >> 16) & 0xF
                rd = (insn >> 12) & 0xF
                imm12 = insn & 0xFFF
                assert u == 1
                base = self.regs[rn]
                addr = (base + imm12) if p else base
                if l:
                    self.regs[rd] = self.mem[addr]
                else:
                    val = self.regs[rd]
                    if 0xFFF30000 <= addr < 0xFFF40000:
                        self.mmio_writes.append((addr, val))
                    else:
                        self.mem[addr] = val
                if not p:
                    self.regs[rn] = (base + imm12) & 0xFFFFFFFF
                self.regs[15] = next_pc
                continue

            raise NotImplementedError(f"Unsupported ARM32 insn 0x{insn:08x} at 0x{pc:08x}")

        raise RuntimeError("Exceeded max_steps without reaching unlock_a4a8f8")


def main() -> None:
    fw = PAYLOAD_PATH.read_bytes()
    profiles = json.loads(JSON_PATH.read_text(encoding="utf-8"))
    patches = parse_toml_patches(TOML_PATH)
    assert len(patches) == 2, f"Expected 2 patches, got {len(patches)}"

    p_hook, p_cave = patches[0], patches[1]

    # 1. Verify original_hex 100% match against payload.bin & at_ms == 4050
    for p in patches:
        assert p["at_ms"] == 4050, f"Expected at_ms=4050, got {p['at_ms']}"
        off = p["address"] - BASE_VA + BASE_OFF
        actual = fw[off : off + len(p["original"])]
        assert actual == p["original"], f"original_hex mismatch at 0x{p['address']:08x}"
        assert len(p["original"]) == len(p["patched"])
    print("[PASS] 1. original_hex matches firmware/x100_211_payload.bin 100% (at_ms=4050)")

    # 2. Verify hook branch target & executable .text cave range
    assert p_hook["address"] == HOOK_SITE_VA
    cave_va = p_cave["address"]
    assert PART2_TEXT_START <= cave_va and (cave_va + len(p_cave["patched"])) <= PART2_TEXT_END, (
        f"Code cave 0x{cave_va:08x} is NOT inside executable main_fw_part2 .text!"
    )
    bl_word = struct.unpack("<I", p_hook["patched"])[0]
    assert (bl_word & 0xFF000000) == 0xEB000000
    imm24 = bl_word & 0x00FFFFFF
    if imm24 & 0x00800000:
        imm24 -= 0x01000000
    decoded_target = (HOOK_SITE_VA + 8 + (imm24 << 2)) & 0xFFFFFFFF
    assert decoded_target == cave_va, f"BL target 0x{decoded_target:08x} != cave 0x{cave_va:08x}"
    print(f"[PASS] 2. Hook BL 0x{HOOK_SITE_VA:08x} -> 0x{cave_va:08x} verified inside .text (0x{PART2_TEXT_START:08x}..0x{PART2_TEXT_END:08x})")

    # 3. Execute passthrough cases (stock FilmSims 0..5, gate != -1, dirty mask without 0x78)
    passthrough_cases = [
        ("PROVIA (id=0)", -1, 0, 0x78),
        ("Velvia (id=1)", -1, 1, 0x78),
        ("ASTIA (id=2)", -1, 2, 0x78),
        ("Stock id=3", -1, 3, 0x78),
        ("Stock id=4", -1, 4, 0x78),
        ("SEPIA (id=5)", -1, 5, 0x78),
        ("Out-of-range id=10", -1, 10, 0x78),
        ("Gate != -1 (id=6, gate=0)", 0, 6, 0x78),
        ("Irrelevant dirty mask (r4=0x04)", -1, 6, 0x04),
        ("Zero dirty mask (r4=0x00)", -1, 9, 0x00),
    ]
    for label, gate, fid, dirty in passthrough_cases:
        emu = MiniArm32Emu(cave_va, p_cave["patched"], gate, fid, dirty)
        end_pc = emu.run()
        assert end_pc == UNLOCK_FN_VA
        assert emu.mmio_writes == [], f"{label} unexpectedly wrote MMIO: {emu.mmio_writes}"
        assert emu.regs[:15] == emu.init_regs[:15], f"{label} clobbered registers!"
    print(f"[PASS] 3. All {len(passthrough_cases)} stock/passthrough cases performed 0 MMIO writes & preserved regs/SP%8==0")

    # 4. Execute custom FilmSims (6=ACROS, 7=CLASSIC_NEG, 8=ETERNA, 9=CLASSIC_CHROME)
    custom_cases = [
        (6, "ACROS"),
        (7, "CLASSIC_NEG"),
        (8, "ETERNA"),
        (9, "CLASSIC_CHROME"),
    ]
    for fid, name in custom_cases:
        emu = MiniArm32Emu(cave_va, p_cave["patched"], -1, fid, 0x78)
        end_pc = emu.run()
        assert end_pc == UNLOCK_FN_VA
        assert emu.regs[:15] == emu.init_regs[:15], f"{name} clobbered registers!"

        written_addrs = [a for a, _ in emu.mmio_writes]
        assert len(emu.mmio_writes) == 30, f"{name}: expected 30 MMIO writes, got {len(emu.mmio_writes)}"
        for a in written_addrs:
            assert a not in FORBIDDEN_MMIO, f"CRITICAL: {name} wrote forbidden MMIO 0x{a:08x}!"
            assert a in VALID_X100_MMIO, f"CRITICAL: {name} wrote unverified MMIO 0x{a:08x}!"

        # Build expected (addr, val) sequence from x100_custom_filmsims.json
        prof = profiles[name]
        expected = (
            [(0xFFF30304, int(prof["0x304_gain"][0]) & 0xFFFFFFFF)]
            + [(0xFFF30400 + 4 * i, int(v) & 0xFFFFFFFF) for i, v in enumerate(prof["0x400_matrix"])]
            + [(0xFFF30500 + 4 * i, int(v) & 0xFFFFFFFF) for i, v in enumerate(prof["0x500_tone"])]
            + [(0xFFF30604 + 4 * i, int(v) & 0xFFFFFFFF) for i, v in enumerate(prof["0x604_chroma"])]
            + [(0xFFF30628 + 4 * i, int(v) & 0xFFFFFFFF) for i, v in enumerate(prof["0x628_tone_tint"])]
            + [(0xFFF3063C, int(prof["0x63c_tone_fade"][0]) & 0xFFFFFFFF)]
            + [(0xFFF30640 + 4 * i, int(v) & 0xFFFFFFFF) for i, v in enumerate(prof["0x640_bands"][:2])]
        )
        assert emu.mmio_writes == expected, f"{name} MMIO write sequence mismatch vs JSON!"
        assert max(written_addrs) == 0xFFF30644, f"{name} max MMIO 0x{max(written_addrs):08x} != 0xfff30644"
        print(f"[PASS] 4.{fid-5} {name:14s} (id={fid}): 30/30 MMIO writes exact match, max=0x{max(written_addrs):08x}, 0 forbidden, steps={emu.steps}")

    print("\nALL TESTS PASSED (P0-1, P0-2, P1-1, P1-2, P2 verified).")


if __name__ == "__main__":
    main()
