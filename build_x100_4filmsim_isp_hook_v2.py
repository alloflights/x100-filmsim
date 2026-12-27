#!/usr/bin/env python3
"""
build_x100_4filmsim_isp_hook_v2.py

Generates a hardware-safe ARM32 ISP Film Simulation Hook v2 for Fujifilm FinePix X100 (v2.11)
and outputs `x100_work/x100_4filmsim_isp_hook_v2.toml` (at_ms = 4050).

Fixes all P0/P1/P2 findings from the 20261226-104126 security & hardware compatibility audit:
  [P0-1] Eliminates out-of-bounds MMIO writes to 0xfff30648..0xfff30654 (non-existent in X100
         v2.11 bit0x40 table 0x0091461c, which strictly ends at 0xfff30644).
  [P0-2] Relocates hook code + read-only LUTs from .data/table zone (0x00de6000) into an
         executable, externally-unreferenced .text cave in main_fw_part2:
         0x00a59804..0x00a59b03 (768 B inside 800 B dead function 0x00a59804..0x00a59b24;
         0 external B/BL callers, 0 movw/movt refs, 0 raw u32 refs in 33.8 MB payload.bin).
  [P1-1] Single source of truth: reads all 4 film profiles directly from
         x100_work/x100_custom_filmsims.json (fixes 0xfff30500 0x65554322 vs 0x66543210 drift).
  [P1-2] Completes safe X100 MMIO coverage within verified register tables:
           - 0xfff30304        (1w, 0x304_gain[0],  inside bit0x08 table 0x009149a4)
           - 0xfff30400..414   (6w, 0x400_matrix,   full   bit0x20 table 0x0090ea38)
           - 0xfff30500..53c   (16w, 0x500_tone,    head of bit0x10 table 0x0090ea68;
                                0xfff30540..578 intentionally left untouched to avoid clobbering
                                secondary hardware tone registers)
           - 0xfff30604..608   (2w, 0x604_chroma,   inside bit0x40 table 0x0091461c)
           - 0xfff30628..62c   (2w, 0x628_tone_tint,inside bit0x40 table 0x0091461c)
           - 0xfff3063c        (1w, 0x63c_tone_fade,inside bit0x40 table 0x0091461c)
           - 0xfff30640..644   (2w, 0x640_bands[0..1], strictly capped at 0xfff30644!)
  [P2]   Enforces AAPCS 8-byte stack alignment: pushes 10 registers ({r0-r7, r12, lr} = 40 B)
         so SP % 8 == 0 holds at every instruction inside the hook body.

PR #1422 (pure-RAM SD boot `ffuser.bin`) offline-patching note:
  - `x100_211_payload.bin` carries a +0x48 byte header relative to `native_flash_off` in
    `firmware.json`:
      payload_off      = va - 0x00770000 + 0x00108048
      native_flash_off = payload_off - 0x48
  - Hook site 0x00a4aeb8: payload_off = 0x003e2f00 (native_flash_off = 0x003e2eb8)
  - Code cave 0x00a59804: payload_off = 0x003f184c (native_flash_off = 0x003f1804)
  - Always verify `original_hex` 100% before patching `ffuser.bin`; offline patching eliminates
    runtime I-cache/D-cache coherency hazards and `at_ms` timing dependencies.
"""

from __future__ import annotations

import json
import pathlib
import struct

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAYLOAD_PATH = ROOT / "firmware" / "x100_211_payload.bin"
JSON_PATH = ROOT / "x100_work" / "x100_custom_filmsims.json"
OUT_TOML = ROOT / "x100_work" / "x100_4filmsim_isp_hook_v2.toml"

BASE_VA = 0x00770000
BASE_OFF = 0x00108048

HOOK_SITE_VA = 0x00A4AEB8      # isp_mmio_flush_a4adb0: bl 0x00a4a8f8
UNLOCK_FN_VA = 0x00A4A8F8      # original unlock_a4a8f8
CAVE_VA = 0x00A59804           # main_fw_part2 .text dead-fn cave (800 B total: 0xa59804..0xa59b24)
LUT_BASE_VA = CAVE_VA + 0x100  # 0x00a59904 (4 * 128 B = 512 B -> ends at 0x00a59b04)
CAVE_TOTAL_SIZE = 768          # 256 B code slot + 512 B LUT tables

STATE_BASE_VA = 0x00FFDF98     # +0x654 -> 0x00ffe5ec (gate == -1), +0x634 -> 0x00ffe5cc (filmsim_id)
AT_MS = 4050

# Film simulation slot mapping: filmsim_id 6..9 -> slot 0..3
SLOT_PROFILES = [
    (6, "ACROS"),
    (7, "CLASSIC_NEG"),
    (8, "ETERNA"),
    (9, "CLASSIC_CHROME"),
]


def va_to_off(va: int) -> int:
    return va - BASE_VA + BASE_OFF


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"[FAIL] {msg}")


# --- Minimal ARM32 encoders ---
def enc_b(pc: int, target: int, link: bool = False, cond: int = 0xE) -> int:
    diff = target - (pc + 8)
    require(diff % 4 == 0, f"Unaligned branch target 0x{target:08x}")
    imm24 = diff >> 2
    require(-(1 << 23) <= imm24 < (1 << 23), f"Branch out of ±32MB range: {diff:#x}")
    op = 0x0B000000 if link else 0x0A000000
    return (cond << 28) | op | (imm24 & 0x00FFFFFF)


def enc_movw(rd: int, imm16: int, cond: int = 0xE) -> int:
    imm4 = (imm16 >> 12) & 0xF
    imm12 = imm16 & 0xFFF
    return (cond << 28) | 0x03000000 | (imm4 << 16) | (rd << 12) | imm12


def enc_movt(rd: int, imm16: int, cond: int = 0xE) -> int:
    imm4 = (imm16 >> 12) & 0xF
    imm12 = imm16 & 0xFFF
    return (cond << 28) | 0x03400000 | (imm4 << 16) | (rd << 12) | imm12


def enc_mov32(rd: int, val: int) -> list[int]:
    return [enc_movw(rd, val & 0xFFFF), enc_movt(rd, (val >> 16) & 0xFFFF)]


def enc_stmdb_sp(reg_mask: int) -> int:
    return 0xE92D0000 | (reg_mask & 0xFFFF)


def enc_ldmia_sp(reg_mask: int) -> int:
    return 0xE8BD0000 | (reg_mask & 0xFFFF)


def enc_tst_imm(rn: int, imm8: int) -> int:
    return 0xE3100000 | (rn << 16) | (imm8 & 0xFF)


def enc_cmp_imm(rn: int, imm8: int) -> int:
    return 0xE3500000 | (rn << 16) | (imm8 & 0xFF)


def enc_cmn_imm(rn: int, imm8: int) -> int:
    return 0xE3700000 | (rn << 16) | (imm8 & 0xFF)


def enc_mov_imm(rd: int, imm8: int) -> int:
    return 0xE3A00000 | (rd << 12) | (imm8 & 0xFF)


def enc_sub_imm(rd: int, rn: int, imm8: int, set_flags: bool = False) -> int:
    s = 1 << 20 if set_flags else 0
    return 0xE2400000 | s | (rn << 16) | (rd << 12) | (imm8 & 0xFF)


def enc_add_lsl(rd: int, rn: int, rm: int, shift: int) -> int:
    return 0xE0800000 | (rn << 16) | (rd << 12) | ((shift & 0x1F) << 7) | (rm & 0xF)


def enc_ldr_imm(rd: int, rn: int, imm12: int) -> int:
    return 0xE5900000 | (rn << 16) | (rd << 12) | (imm12 & 0xFFF)


def enc_ldr_post(rd: int, rn: int, imm12: int) -> int:
    return 0xE4900000 | (rn << 16) | (rd << 12) | (imm12 & 0xFFF)


def enc_str_post(rd: int, rn: int, imm12: int) -> int:
    return 0xE4800000 | (rn << 16) | (rd << 12) | (imm12 & 0xFFF)


def assemble_hook_code(cave_va: int, lut_base_va: int) -> bytes:
    """
    Assembles the ARM32 ISP Hook v2 payload starting at `cave_va`.

    Register usage inside hook (all saved/restored, 10 regs = 40 B -> SP % 8 == 0):
      r0  : scratch word loaded from LUT
      r2  : STATE_BASE_VA (0x00ffdf98)
      r3  : state/filmsim_id scratch
      r4  : dirty bitmask from isp_mmio_flush_a4adb0 (read-only)
      r5  : LUT cursor pointer
      r6  : MMIO destination pointer
      r7  : loop counter
      r12 : saved/restored for AAPCS 8-byte stack alignment
      lr  : saved/restored before tail-branch `b UNLOCK_FN_VA`
    """
    insns: list[int] = []
    fixups: list[tuple[int, str, int]] = []  # (idx, label, cond)
    labels: dict[str, int] = {}

    def emit(word: int) -> None:
        insns.append(word)

    def emit_branch(label: str, cond: int) -> None:
        fixups.append((len(insns), label, cond))
        insns.append(0)  # placeholder

    def mark(label: str) -> None:
        labels[label] = len(insns)

    def emit_mmio_block(mmio_addr: int, count: int) -> None:
        for w in enc_mov32(6, mmio_addr):
            emit(w)
        if count == 1:
            emit(enc_ldr_post(0, 5, 4))
            emit(enc_str_post(0, 6, 4))
        elif count == 2:
            emit(enc_ldr_post(0, 5, 4))
            emit(enc_str_post(0, 6, 4))
            emit(enc_ldr_post(0, 5, 4))
            emit(enc_str_post(0, 6, 4))
        else:
            emit(enc_mov_imm(7, count))
            loop_pc_idx = len(insns)
            emit(enc_ldr_post(0, 5, 4))
            emit(enc_str_post(0, 6, 4))
            emit(enc_sub_imm(7, 7, 1, set_flags=True))
            # bne loop_pc_idx
            pc = cave_va + len(insns) * 4
            tgt = cave_va + loop_pc_idx * 4
            emit(enc_b(pc, tgt, link=False, cond=0x1))  # NE

    # 1. Prologue: push 10 registers ({r0-r7, r12, lr} = 40 B, preserves SP % 8 == 0)
    SAVE_MASK = 0x50FF  # bits 0..7, 12, 14 (lr)
    emit(enc_stmdb_sp(SAVE_MASK))

    # 2. Check dirty bitmask: bit 0x08 (0x300), 0x10 (0x500), 0x20 (0x400), 0x40 (0x600)
    emit(enc_tst_imm(4, 0x78))
    emit_branch("exit", cond=0x0)  # EQ

    # 3. Check gate: *(u32*)(0x00ffdf98 + 0x654) == -1 (0x00ffe5ec)
    for w in enc_mov32(2, STATE_BASE_VA):
        emit(w)
    emit(enc_ldr_imm(3, 2, 0x654))
    emit(enc_cmn_imm(3, 1))
    emit_branch("exit", cond=0x1)  # NE

    # 4. Check filmsim_id: *(u32*)(0x00ffdf98 + 0x634) in {6, 7, 8, 9} (0x00ffe5cc)
    emit(enc_ldr_imm(3, 2, 0x634))
    emit(enc_sub_imm(3, 3, 6))
    emit(enc_cmp_imm(3, 3))
    emit_branch("exit", cond=0x8)  # HI (unsigned > 3, catches <6 and >9)

    # 5. Compute LUT pointer: r5 = lut_base_va + (slot << 7)
    for w in enc_mov32(5, lut_base_va):
        emit(w)
    emit(enc_add_lsl(5, 5, 3, 7))

    # 6. Write verified X100 EXR Pro MMIO registers (30 words total, strictly <= 0xfff30644)
    emit_mmio_block(0xFFF30304, 1)   # word[0]     : 0x304_gain[0]   (bit 0x08 table 0x009149a4)
    emit_mmio_block(0xFFF30400, 6)   # word[1..6]  : 0x400_matrix    (bit 0x20 table 0x0090ea38)
    emit_mmio_block(0xFFF30500, 16)  # word[7..22] : 0x500_tone      (bit 0x10 table 0x0090ea68)
    emit_mmio_block(0xFFF30604, 2)   # word[23..24]: 0x604_chroma    (bit 0x40 table 0x0091461c)
    emit_mmio_block(0xFFF30628, 2)   # word[25..26]: 0x628_tone_tint (bit 0x40 table 0x0091461c)
    emit_mmio_block(0xFFF3063C, 1)   # word[27]    : 0x63c_tone_fade (bit 0x40 table 0x0091461c)
    emit_mmio_block(0xFFF30640, 2)   # word[28..29]: 0x640_bands[0..1] (capped at 0xfff30644!)

    # 7. Epilogue: restore 10 registers and tail-call original unlock_a4a8f8
    mark("exit")
    emit(enc_ldmia_sp(SAVE_MASK))
    tail_pc = cave_va + len(insns) * 4
    emit(enc_b(tail_pc, UNLOCK_FN_VA, link=False, cond=0xE))

    # Resolve forward branches
    for idx, label, cond in fixups:
        pc = cave_va + idx * 4
        tgt = cave_va + labels[label] * 4
        insns[idx] = enc_b(pc, tgt, link=False, cond=cond)

    code_bytes = struct.pack(f"<{len(insns)}I", *insns)
    require(len(code_bytes) <= 0x100, f"Hook code too large ({len(code_bytes)} B > 256 B)")
    return code_bytes.ljust(0x100, b"\x00")


def build_lut_tables(profiles_json: dict) -> bytes:
    """
    Packs 4x 32-word (128 B each, 512 B total) LUT tables directly from x100_custom_filmsims.json.
    """
    out = bytearray()
    for filmsim_id, name in SLOT_PROFILES:
        prof = profiles_json[name]
        w_304 = [int(prof["0x304_gain"][0]) & 0xFFFFFFFF]
        w_400 = [int(x) & 0xFFFFFFFF for x in prof["0x400_matrix"]]
        w_500 = [int(x) & 0xFFFFFFFF for x in prof["0x500_tone"]]
        w_604 = [int(x) & 0xFFFFFFFF for x in prof["0x604_chroma"]]
        w_628 = [int(x) & 0xFFFFFFFF for x in prof["0x628_tone_tint"]]
        w_63c = [int(prof["0x63c_tone_fade"][0]) & 0xFFFFFFFF]
        w_640 = [int(x) & 0xFFFFFFFF for x in prof["0x640_bands"][:2]]  # strictly 0x640 & 0x644!

        require(len(w_400) == 6, f"{name}: expected 6 matrix words, got {len(w_400)}")
        require(len(w_500) == 16, f"{name}: expected 16 tone words, got {len(w_500)}")
        require(len(w_604) == 2, f"{name}: expected 2 chroma words, got {len(w_604)}")
        require(len(w_628) == 2, f"{name}: expected 2 tone_tint words, got {len(w_628)}")
        require(len(w_640) == 2, f"{name}: expected 2 band words, got {len(w_640)}")

        slot_words = w_304 + w_400 + w_500 + w_604 + w_628 + w_63c + w_640 + [0, 0]
        require(len(slot_words) == 32, f"{name}: expected 32 slot words, got {len(slot_words)}")
        out.extend(struct.pack("<32I", *slot_words))

    require(len(out) == 512, f"Expected 512-byte LUT, got {len(out)}")
    return bytes(out)


def main() -> None:
    fw = PAYLOAD_PATH.read_bytes()
    profiles = json.loads(JSON_PATH.read_text(encoding="utf-8"))

    # 1. Verify hook site original instruction
    hook_off = va_to_off(HOOK_SITE_VA)
    orig_hook_bytes = fw[hook_off : hook_off + 4]
    expected_orig = struct.pack("<I", enc_b(HOOK_SITE_VA, UNLOCK_FN_VA, link=True))
    require(
        orig_hook_bytes == expected_orig,
        f"Hook site 0x{HOOK_SITE_VA:08x} mismatch: got {orig_hook_bytes.hex()}, expected {expected_orig.hex()}",
    )
    patched_hook_bytes = struct.pack("<I", enc_b(HOOK_SITE_VA, CAVE_VA, link=True))

    # 2. Extract original bytes of .text code cave and assemble v2 payload
    cave_off = va_to_off(CAVE_VA)
    orig_cave_bytes = fw[cave_off : cave_off + CAVE_TOTAL_SIZE]
    require(len(orig_cave_bytes) == CAVE_TOTAL_SIZE, f"orig_cave_bytes size mismatch: {len(orig_cave_bytes)}")

    code_block = assemble_hook_code(CAVE_VA, LUT_BASE_VA)
    lut_block = build_lut_tables(profiles)
    patched_cave_bytes = code_block + lut_block
    require(len(patched_cave_bytes) == CAVE_TOTAL_SIZE, f"patched_cave_bytes size mismatch: {len(patched_cave_bytes)}")

    # 3. Emit TOML
    toml_text = f"""# ============================================================================
# Fujifilm FinePix X100 (Ver. 2.11) - Safe 4-in-1 ISP Hook Film Simulation v2
# Generated by: x100_work/build_x100_4filmsim_isp_hook_v2.py
# Source of truth: x100_work/x100_custom_filmsims.json
# ============================================================================
# Security & Real-Hardware Fixes (v2 vs v1):
#   [P0-1] Removed invalid MMIO writes 0xfff30648..0xfff30654 (capped at 0xfff30644)
#   [P0-2] Relocated from .data (0x00de6000) to executable .text dead-fn cave
#          0x00a59804..0x00a59b03 (inside 800B unreferenced fn 0x00a59804..0x00a59b24)
#   [P1-1] Unified 0xfff30500 header directly from JSON (0x66543210, zero drift)
#   [P1-2] Added 0xfff30304 (gain) & 0xfff3063c (tone_fade); kept 0xfff30540..578 intact
#   [P2]   AAPCS 8-byte stack alignment: push/pop 10 regs ({{r0-r7, r12, lr}} = 40 B)
#
# PR #1422 (`ffuser.bin` pure-RAM SD boot) Offline-Patching Reference:
#   - `x100_211_payload.bin` has a +0x48 byte header over raw `native_flash_off`:
#       Hook 0x00a4aeb8: payload_off = 0x{hook_off:08x} | native_flash_off = 0x{hook_off - 0x48:08x}
#       Cave 0x00a59804: payload_off = 0x{cave_off:08x} | native_flash_off = 0x{cave_off - 0x48:08x}
#   - Offline patching into `ffuser.bin` avoids runtime I-cache/D-cache coherency races
#     and eliminates emulator-only `at_ms` timing dependencies. Always verify `original_hex`
#     100% before writing into `ffuser.bin`.
# ============================================================================

[[patch]]
address = {HOOK_SITE_VA}  # 0x{HOOK_SITE_VA:08x} (isp_mmio_flush_a4adb0: bl 0x{UNLOCK_FN_VA:08x} -> bl 0x{CAVE_VA:08x})
original_hex = "{orig_hook_bytes.hex()}"
patched_hex = "{patched_hook_bytes.hex()}"
at_ms = {AT_MS}
reason = "ISP Hook v2: branch 0x{HOOK_SITE_VA:08x} -> 0x{CAVE_VA:08x} (.text executable cave)"

[[patch]]
address = {CAVE_VA}  # 0x{CAVE_VA:08x} (ARM32 AAPCS-aligned hook + 4x32-word safe X100 MMIO tables, {CAVE_TOTAL_SIZE}B)
original_hex = "{orig_cave_bytes.hex()}"
patched_hex = "{patched_cave_bytes.hex()}"
at_ms = {AT_MS}
reason = "ISP Hook v2 payload: safe X100 EXR Pro MMIO injector (<=0xfff30644) + ACROS/ClassicNeg/ETERNA/ClassicChrome LUTs"
"""
    OUT_TOML.write_text(toml_text, encoding="utf-8")
    print(f"[OK] Generated {OUT_TOML}")
    print(f"     Hook site : 0x{HOOK_SITE_VA:08x} (payload_off=0x{hook_off:08x}, flash_off=0x{hook_off-0x48:08x})")
    print(f"     Code cave : 0x{CAVE_VA:08x}..0x{CAVE_VA+CAVE_TOTAL_SIZE-1:08x} ({CAVE_TOTAL_SIZE} B, payload_off=0x{cave_off:08x}, flash_off=0x{cave_off-0x48:08x})")
    print(f"     LUT base  : 0x{LUT_BASE_VA:08x} (4 x 128 B = 512 B)")


if __name__ == "__main__":
    main()
