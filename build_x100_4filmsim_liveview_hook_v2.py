#!/usr/bin/env python3
"""
Build X100 (Ver. 2.11) Live View 4-in-1 Film Simulation Hook v2.2.

Architecture (100% orthogonal to Still Hook v2 @ 0x00a4aeb8 / 0x00a59804..0x00a59b03):
  - Code + LUT cave in main_fw_part2 .text: 0x009f4640..0x009f493f (768 bytes,
    inside unreferenced dead function 0x009f4640..0x009f4968, preceded by pop {r4,r11,pc},
    0 external B/BL/MOVW+MOVT/u32 references across the entire 33.8 MB payload).
  - Dual hook sites (both inside Live View ISP domain lock #2048):
      1. 0x00a4ada0 (liveview_isp_flush_a4acdc tail): bl 0x00a4a8f8 -> bl 0x009f4640
      2. 0x00a4ae18 (isp_mmio_flush_a4adb0 LV half):  bl 0x00a4a8f8 -> bl 0x009f4640
  - AAPCS 8-byte stack alignment: stmdb/ldmia sp!, {r0-r7, r12, lr} (10 regs = 40 B),
    followed by tail-branch `b 0x00a4a8f8` to release ISP lock #2048.
  - v2.2 WB-invariant static BSS enum guard (zero MMIO readback, real-hardware safe):
      *(u32*)0x00ffe478 (0x00ffdf98 + 0x4e0):
        * 0..6 (PROVIA/Velvia/ASTIA/SEPIA/etc.) & >=11 -> 100% 0-write passthrough
        * 7  -> ACROS (table idx 0)
        * 8  -> CLASSIC_NEG (table idx 1)
        * 9  -> ETERNA (table idx 2)
        * 10 -> CLASSIC_CHROME (table idx 3)
  - Single source of truth: x100_work/x100_custom_filmsims.json
    Writes 30 Live View ISP words:
      * 0xfff21118..0xfff2112c (6w:  3x3 color matrix)
      * 0xfff2115c..0xfff21198 (16w: 28-point cubic Bezier tone curve)
      * 0xfff21210..0xfff21214 (2w:  2x2 chroma matrix; unlocks color on 8/9/10, 0 on ACROS)
      * 0xfff2124c..0xfff21260 (6w:  luma bounds + 5 luma chroma bands)
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

ROOT = Path("/Volumes/cqy/x100逆向")
WORK_DIR = ROOT / "x100_work"
PAYLOAD_PATH = ROOT / "firmware/x100_211_payload.bin"
FILMSIMS_JSON = WORK_DIR / "x100_custom_filmsims.json"
OUT_TOML = WORK_DIR / "x100_4filmsim_liveview_hook_v2.toml"

RAM_BASE = 0x00770000
PAY_START = 0x00108048
PAY_END = 0x0086D948
FLASH_HEADER_DELTA = 0x48  # PR #1422 ffuser.bin native_flash_off = payload_off - 0x48

# Orthogonal .text dead-function cave (0x009f4640..0x009f4968, 808 B total; we use 768 B)
HOOK_VA = 0x009F4640
TABLE_VA = HOOK_VA + 0x100  # 0x009f4740..0x009f493f (4 * 128 B = 512 B)
CAVE_SIZE = 0x300  # 768 B

# Dual Live View hook sites (both originally `bl 0x00a4a8f8`)
HOOK_SITE_A = 0x00A4ADA0  # liveview_isp_flush_a4acdc tail
HOOK_SITE_B = 0x00A4AE18  # isp_mmio_flush_a4adb0 Live View half tail
UNLOCK_FN_VA = 0x00A4A8F8

AT_MS = 4050

# Static BSS enum 0x00ffe478 mapping: 7=ACROS, 8=CLASSIC_NEG, 9=ETERNA, 10=CLASSIC_CHROME
SLOT_ORDER = [
    (7, "ACROS"),
    (8, "CLASSIC_NEG"),
    (9, "ETERNA"),
    (10, "CLASSIC_CHROME"),
]


# ---------------------------------------------------------------------------
# ARM32 Instruction Encoders
# ---------------------------------------------------------------------------


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"[FAIL] {msg}")


def enc_b(pc: int, target: int, link: bool = False, cond: int = 0xE) -> int:
    delta = target - (pc + 8)
    require(delta % 4 == 0, f"Unaligned branch delta {delta}")
    imm24 = delta >> 2
    require(-(1 << 23) <= imm24 < (1 << 23), f"Branch out of +/-32MB range: {delta}")
    op = 0x0B000000 if link else 0x0A000000
    return (cond << 28) | op | (imm24 & 0xFFFFFF)


def enc_movw(rd: int, imm16: int, cond: int = 0xE) -> int:
    imm16 &= 0xFFFF
    return (cond << 28) | 0x03000000 | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF)


def enc_movt(rd: int, imm16: int, cond: int = 0xE) -> int:
    imm16 &= 0xFFFF
    return (cond << 28) | 0x03400000 | ((imm16 >> 12) << 16) | (rd << 12) | (imm16 & 0xFFF)


def enc_mov_imm(rd: int, imm8: int, cond: int = 0xE) -> int:
    require(0 <= imm8 <= 255, f"imm8 out of range: {imm8}")
    return (cond << 28) | 0x03A00000 | (rd << 12) | imm8


def enc_ldr_imm(rt: int, rn: int, offset: int, cond: int = 0xE) -> int:
    u = 1 if offset >= 0 else 0
    imm12 = abs(offset)
    require(imm12 < 4096, f"imm12 out of range: {imm12}")
    return (cond << 28) | 0x05100000 | (u << 23) | (rn << 16) | (rt << 12) | imm12


def enc_ldr_post(rt: int, rn: int, imm12: int = 4, cond: int = 0xE) -> int:
    return (cond << 28) | 0x04900000 | (rn << 16) | (rt << 12) | (imm12 & 0xFFF)


def enc_str_post(rt: int, rn: int, imm12: int = 4, cond: int = 0xE) -> int:
    return (cond << 28) | 0x04800000 | (rn << 16) | (rt << 12) | (imm12 & 0xFFF)


def enc_add_imm(rd: int, rn: int, imm8: int, cond: int = 0xE) -> int:
    require(0 <= imm8 <= 255, f"imm8 out of range: {imm8}")
    return (cond << 28) | 0x02800000 | (rn << 16) | (rd << 12) | imm8


def enc_sub_imm(rd: int, rn: int, imm8: int, s: bool = False, cond: int = 0xE) -> int:
    require(0 <= imm8 <= 255, f"imm8 out of range: {imm8}")
    sbit = (1 << 20) if s else 0
    return (cond << 28) | 0x02400000 | sbit | (rn << 16) | (rd << 12) | imm8


def enc_cmp_imm(rn: int, imm8: int, cond: int = 0xE) -> int:
    require(0 <= imm8 <= 255, f"imm8 out of range: {imm8}")
    return (cond << 28) | 0x03500000 | (rn << 16) | imm8


def enc_add_lsl(rd: int, rn: int, rm: int, shift: int, cond: int = 0xE) -> int:
    require(0 <= shift < 32, f"shift out of range: {shift}")
    return (cond << 28) | 0x00800000 | (rn << 16) | (rd << 12) | (shift << 7) | rm


def assemble_lv_hook() -> bytes:
    """Assemble lv_filmsim_hook v2.2 at HOOK_VA (padded to 0x100 bytes)."""
    insns: list[int] = []

    def cur_pc() -> int:
        return HOOK_VA + len(insns) * 4

    # 0. Prologue: stmdb sp!, {r0-r7, r12, lr} (10 regs = 40 B, 8-byte aligned)
    insns.append(0xE92D50FF)

    # 1. WB-invariant static BSS enum guard: *(u32*)0x00ffe478 in {7, 8, 9, 10}
    #    7->0 (ACROS), 8->1 (CLASSIC_NEG), 9->2 (ETERNA), 10->3 (CLASSIC_CHROME)
    insns.append(enc_movw(2, 0xE478))
    insns.append(enc_movt(2, 0x00FF))
    insns.append(enc_ldr_imm(3, 2, 0))
    insns.append(enc_sub_imm(3, 3, 7))
    insns.append(enc_cmp_imm(3, 3))
    bhi_guard_idx = len(insns)
    insns.append(0)  # placeholder: bhi .passthrough

    # 2. r5 = TABLE_VA + r3 * 0x80
    insns.append(enc_movw(5, TABLE_VA & 0xFFFF))
    insns.append(enc_movt(5, (TABLE_VA >> 16) & 0xFFFF))
    insns.append(enc_add_lsl(5, 5, 3, 7))

    # 3. Write 6 words -> 0xfff21118..0xfff2112c (3x3 color matrix)
    insns.append(enc_movw(6, 0x1118))
    insns.append(enc_movt(6, 0xFFF2))
    insns.append(enc_mov_imm(7, 6))
    loop_mat_va = cur_pc()
    insns.append(enc_ldr_post(0, 5, 4))
    insns.append(enc_str_post(0, 6, 4))
    insns.append(enc_sub_imm(7, 7, 1, s=True))
    insns.append(enc_b(cur_pc(), loop_mat_va, link=False, cond=0x1))  # bne

    # 4. Write 16 words -> 0xfff2115c..0xfff21198 (28-pt Bezier tone curve)
    insns.append(enc_movw(6, 0x115C))
    insns.append(enc_movt(6, 0xFFF2))
    insns.append(enc_mov_imm(7, 16))
    loop_tone_va = cur_pc()
    insns.append(enc_ldr_post(0, 5, 4))
    insns.append(enc_str_post(0, 6, 4))
    insns.append(enc_sub_imm(7, 7, 1, s=True))
    insns.append(enc_b(cur_pc(), loop_tone_va, link=False, cond=0x1))  # bne

    # 5. Write 2 words -> 0xfff21210..0xfff21214 (2x2 chroma matrix)
    insns.append(enc_movw(6, 0x1210))
    insns.append(enc_movt(6, 0xFFF2))
    insns.append(enc_ldr_post(0, 5, 4))
    insns.append(enc_str_post(0, 6, 4))
    insns.append(enc_ldr_post(0, 5, 4))
    insns.append(enc_str_post(0, 6, 4))

    # 6. Skip 2 reserved tone_tint words in 32-word table (keep layout identical to Still LUT)
    insns.append(enc_add_imm(5, 5, 8))

    # 7. Write 6 words -> 0xfff2124c..0xfff21260 (luma bounds + 5 luma chroma bands)
    insns.append(enc_movw(6, 0x124C))
    insns.append(enc_movt(6, 0xFFF2))
    insns.append(enc_mov_imm(7, 6))
    loop_band_va = cur_pc()
    insns.append(enc_ldr_post(0, 5, 4))
    insns.append(enc_str_post(0, 6, 4))
    insns.append(enc_sub_imm(7, 7, 1, s=True))
    insns.append(enc_b(cur_pc(), loop_band_va, link=False, cond=0x1))  # bne

    # 8. Epilogue (.passthrough): ldmia sp!, {r0-r7, r12, lr} ; b 0x00a4a8f8
    passthrough_va = cur_pc()
    insns[bhi_guard_idx] = enc_b(HOOK_VA + bhi_guard_idx * 4, passthrough_va, link=False, cond=0x8)

    insns.append(0xE8BD50FF)
    insns.append(enc_b(cur_pc(), UNLOCK_FN_VA, link=False, cond=0xE))

    code = b"".join(struct.pack("<I", w) for w in insns)
    require(len(code) <= 0x100, f"Hook code too large: {len(code)} bytes")
    return code + b"\x00" * (0x100 - len(code))


def build_lut_tables(filmsims: dict) -> bytes:
    """Build 4 x 32-word (512-byte) parameter tables from x100_custom_filmsims.json."""
    out = bytearray()
    for _slot, name in SLOT_ORDER:
        e = filmsims[name]
        words = (
            list(e["0x400_matrix"])
            + list(e["0x500_tone"])
            + list(e["0x604_chroma"])
            + list(e["0x628_tone_tint"])
            + list(e["0x640_bands"])
        )
        require(len(words) == 32, f"{name}: expected 32 words, got {len(words)}")
        for w in words:
            out.extend(struct.pack("<I", int(w) & 0xFFFFFFFF))
    require(len(out) == 0x200, f"Expected 0x200-byte LUT, got {len(out)}")
    return bytes(out)


def va_to_payload_off(va: int) -> int:
    return PAY_START + (va - RAM_BASE)


def main() -> int:
    pay = PAYLOAD_PATH.read_bytes()
    filmsims = json.loads(FILMSIMS_JSON.read_text(encoding="utf-8"))

    # Verify original instructions at both Live View hook sites
    orig_a = pay[va_to_payload_off(HOOK_SITE_A) : va_to_payload_off(HOOK_SITE_A) + 4]
    orig_b = pay[va_to_payload_off(HOOK_SITE_B) : va_to_payload_off(HOOK_SITE_B) + 4]
    exp_orig_a = struct.pack("<I", enc_b(HOOK_SITE_A, UNLOCK_FN_VA, link=True))
    exp_orig_b = struct.pack("<I", enc_b(HOOK_SITE_B, UNLOCK_FN_VA, link=True))
    require(orig_a == exp_orig_a, f"Site A mismatch: {orig_a.hex()} != {exp_orig_a.hex()}")
    require(orig_b == exp_orig_b, f"Site B mismatch: {orig_b.hex()} != {exp_orig_b.hex()}")

    patch_a = struct.pack("<I", enc_b(HOOK_SITE_A, HOOK_VA, link=True))
    patch_b = struct.pack("<I", enc_b(HOOK_SITE_B, HOOK_VA, link=True))

    orig_cave = pay[va_to_payload_off(HOOK_VA) : va_to_payload_off(HOOK_VA) + CAVE_SIZE]
    patch_cave = assemble_lv_hook() + build_lut_tables(filmsims)
    require(len(orig_cave) == CAVE_SIZE and len(patch_cave) == CAVE_SIZE, "Cave size mismatch")

    # Verify zero overlap with Still Hook v2 (0x00a4aeb8, 0x00a59804..0x00a59b03)
    require(not (HOOK_VA < 0x00A59B04 and HOOK_VA + CAVE_SIZE > 0x00A59804), "Cave overlaps Still Hook v2")
    require(HOOK_SITE_A != 0x00A4AEB8 and HOOK_SITE_B != 0x00A4AEB8, "Hook site overlaps Still Hook v2")

    # Render TOML with PR #1422 ffuser.bin offset reference
    def off_comment(va: int) -> str:
        po = va_to_payload_off(va)
        return f"VA 0x{va:08x} | payload_off=0x{po:06x} | PR#1422 native_flash_off=0x{po - FLASH_HEADER_DELTA:06x}"

    toml_lines = [
        "# ============================================================================",
        "# Fujifilm FinePix X100 (Ver. 2.11) - Live View 4-in-1 FilmSim Hook v2.2",
        "# Orthogonal to Still Hook v2 (0x00a4aeb8 / 0x00a59804..0x00a59b03).",
        "# Guard: WB-invariant static BSS enum *(u32*)0x00ffe478 in {7,8,9,10}.",
        "# Single source of truth: x100_work/x100_custom_filmsims.json",
        "# ============================================================================",
        f"# Code+LUT cave: {off_comment(HOOK_VA)} (768 B)",
        f"# Hook site A:   {off_comment(HOOK_SITE_A)} (liveview_isp_flush_a4acdc)",
        f"# Hook site B:   {off_comment(HOOK_SITE_B)} (isp_mmio_flush_a4adb0 LV half)",
        "# ============================================================================",
        "",
        "[[patch]]",
        f"address = {HOOK_SITE_A}  # {off_comment(HOOK_SITE_A)}",
        f'original_hex = "{orig_a.hex()}"',
        f'patched_hex = "{patch_a.hex()}"',
        f"at_ms = {AT_MS}",
        'reason = "LiveView ISP Hook A: liveview_isp_flush_a4acdc tail bl 0xa4a8f8 -> bl 0x009f4640"',
        "",
        "[[patch]]",
        f"address = {HOOK_SITE_B}  # {off_comment(HOOK_SITE_B)}",
        f'original_hex = "{orig_b.hex()}"',
        f'patched_hex = "{patch_b.hex()}"',
        f"at_ms = {AT_MS}",
        'reason = "LiveView ISP Hook B: isp_mmio_flush_a4adb0 LV half tail bl 0xa4a8f8 -> bl 0x009f4640"',
        "",
        "[[patch]]",
        f"address = {HOOK_VA}  # {off_comment(HOOK_VA)} (code 256B + 4x32-word LUT 512B)",
        f'original_hex = "{orig_cave.hex()}"',
        f'patched_hex = "{patch_cave.hex()}"',
        f"at_ms = {AT_MS}",
        'reason = "LiveView ISP Hook v2.2 payload: 0x00ffe478 enum ARM32 0xfff21118..0xfff21260 injector + 4 FilmSim LUTs"',
        "",
    ]

    OUT_TOML.write_text("\n".join(toml_lines), encoding="utf-8")
    print(f"Wrote {OUT_TOML} ({OUT_TOML.stat().st_size} bytes)")
    print(f"  Code+LUT cave: {off_comment(HOOK_VA)} .. 0x{HOOK_VA + CAVE_SIZE - 1:08x}")
    print(f"  Hook site A:   {off_comment(HOOK_SITE_A)}  {orig_a.hex()} -> {patch_a.hex()}")
    print(f"  Hook site B:   {off_comment(HOOK_SITE_B)}  {orig_b.hex()} -> {patch_b.hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
