#!/usr/bin/env python3
"""
Build X100 (fw 2.11) Still ISP 4-in-1 FilmSim Hook v2.3 TOML.

v2.3 vs v2:
  1. Adds 2nd Still hook site at 0x009edb20 (BL unlock_a4a8f8(0x100) inside
     0x009ed4bc, the Still/LV pipeline-restore path) alongside 0x00a4aeb8.
  2. Drops fragile `tst r4, #0x78` check and unifies gate to the exact same
     WB-invariant static BSS enum `*(u32*)0x00ffe478 in {7,8,9,10}` as LiveView
     Hook v2.3 (7=ACROS, 8=CLASSIC_NEG, 9=ETERNA, 10=CLASSIC_CHROME).
  3. Stops clobbering 0xfff30304 (leaves camera's live WB/AE pre-gains
     0xfff30300..0x308 intact, matching LiveView Hook v2.3).
  4. Writes PROVIA color baseline to residual B&W-slot control registers:
     - 0xfff30540 = 0x3fff0000 (secondary tone header)
     - 0xfff30600 = 0x00000000 (chroma mode control)
     - 0xfff3060c = 0x78502814 (hue/sat thresholds)
     - 0xfff30610..0xfff30620 (5 words) = 0x00000080 (neutral hue/sat gains)
     - 0xfff30624 = 0x00000000
     Strictly capped at <= 0xfff30644 (zero writes to 0xfff30648..0xfff30654).
  5. Explicit require() checks (safe under python3 -O).
"""
from __future__ import annotations

import json
import pathlib
import struct

ROOT = pathlib.Path("/Volumes/cqy/x100逆向")
PAYLOAD_PATH = ROOT / "firmware" / "x100_211_payload.bin"
JSON_PATH = ROOT / "x100_work" / "x100_custom_filmsims.json"
OUT_TOML = ROOT / "x100_work" / "x100_4filmsim_isp_hook_v23.toml"

BASE_VA = 0x00770000
BASE_OFF = 0x00108048

HOOK_SITE_A = 0x00A4AEB8  # isp_mmio_flush_a4adb0 (Still half) -> BL 0x00a4a8f8
HOOK_SITE_B = 0x009EDB20  # 0x009ed4bc (Still ISP restore) -> BL 0x00a4a8f8
UNLOCK_FN_VA = 0x00A4A8F8

CAVE_VA = 0x00A59804
LUT_BASE_VA = 0x00A59904
CAVE_TOTAL_SIZE = 0x300

SLOT_PROFILES = [
    (7, "ACROS"),
    (8, "CLASSIC_NEG"),
    (9, "ETERNA"),
    (10, "CLASSIC_CHROME"),
]


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"[FAIL] {msg}")


def va_to_off(va: int) -> int:
    return va - BASE_VA + BASE_OFF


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


def enc_cmp_imm(rn: int, imm8: int) -> int:
    return 0xE3500000 | (rn << 16) | (imm8 & 0xFF)


def enc_mov_imm(rd: int, imm8: int) -> int:
    return 0xE3A00000 | (rd << 12) | (imm8 & 0xFF)


def enc_sub_imm(rd: int, rn: int, imm8: int, set_flags: bool = False) -> int:
    s = 1 << 20 if set_flags else 0
    return 0xE2400000 | s | (rn << 16) | (rd << 12) | (imm8 & 0xFF)


def enc_add_lsl(rd: int, rn: int, rm: int, shift: int) -> int:
    return 0xE0800000 | (rn << 16) | (rd << 12) | ((shift & 0x1F) << 7) | (rm & 0xF)


def enc_ldr_imm(rd: int, rn: int, imm12: int) -> int:
    return 0xE5900000 | (rn << 16) | (rd << 12) | (imm12 & 0xFFF)


def enc_str_imm(rd: int, rn: int, imm12: int) -> int:
    return 0xE5800000 | (rn << 16) | (rd << 12) | (imm12 & 0xFFF)


def enc_ldr_post(rd: int, rn: int, imm12: int) -> int:
    return 0xE4900000 | (rn << 16) | (rd << 12) | (imm12 & 0xFFF)


def enc_str_post(rd: int, rn: int, imm12: int) -> int:
    return 0xE4800000 | (rn << 16) | (rd << 12) | (imm12 & 0xFFF)


def assemble_hook_code(cave_va: int, lut_base_va: int) -> bytes:
    insns: list[int] = []
    fixups: list[tuple[int, str, int]] = []
    labels: dict[str, int] = {}

    def emit(word: int) -> None:
        insns.append(word)

    def emit_branch(label: str, cond: int) -> None:
        fixups.append((len(insns), label, cond))
        insns.append(0)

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
            pc = cave_va + len(insns) * 4
            tgt = cave_va + loop_pc_idx * 4
            emit(enc_b(pc, tgt, link=False, cond=0x1))

    # 1. Prologue: push 10 regs ({r0-r7, r12, lr} = 40 B, SP % 8 == 0)
    SAVE_MASK = 0x50FF
    emit(enc_stmdb_sp(SAVE_MASK))

    # 2. Unified WB-invariant static BSS enum guard: *(u32*)0x00ffe478 in {7,8,9,10}
    for w in enc_mov32(2, 0x00FFE478):
        emit(w)
    emit(enc_ldr_imm(3, 2, 0))
    emit(enc_sub_imm(3, 3, 7))
    emit(enc_cmp_imm(3, 3))
    emit_branch("exit", cond=0x8)  # HI (>3)

    # 3. r5 = lut_base_va + (slot << 7)
    for w in enc_mov32(5, lut_base_va):
        emit(w)
    emit(enc_add_lsl(5, 5, 3, 7))

    # 4. Write Still LUT words (29 words: matrix, tone[0..15], chroma, tone_tint, tone_fade, bands[0..1])
    #    Note: 0xfff30304 is intentionally NOT overwritten to preserve camera live WB gains!
    emit_mmio_block(0xFFF30400, 6)   # word[0..5]  : 0x400_matrix
    emit_mmio_block(0xFFF30500, 16)  # word[6..21] : 0x500_tone[0..15]
    # Write PROVIA color baseline to 0xfff30540 (0x3fff0000) right after 0x53c!
    for w in enc_mov32(0, 0x3FFF0000):
        emit(w)
    emit(enc_str_post(0, 6, 4))      # r6 is already 0xfff30540!

    # Write PROVIA color baseline to 0xfff30600 (0), then LUT 0x604..0x608, then PROVIA 0x60c..0x624
    for w in enc_mov32(6, 0xFFF30600):
        emit(w)
    emit(enc_mov_imm(0, 0))
    emit(enc_str_post(0, 6, 4))      # 0xfff30600 = 0x00000000
    emit(enc_ldr_post(0, 5, 4))
    emit(enc_str_post(0, 6, 4))      # 0xfff30604 = chroma[0]
    emit(enc_ldr_post(0, 5, 4))
    emit(enc_str_post(0, 6, 4))      # 0xfff30608 = chroma[1]
    for w in enc_mov32(0, 0x78502814):
        emit(w)
    emit(enc_str_post(0, 6, 4))      # 0xfff3060c = 0x78502814
    emit(enc_mov_imm(0, 0x80))
    emit(enc_mov_imm(7, 5))
    loop_hue_idx = len(insns)
    emit(enc_str_post(0, 6, 4))      # 0xfff30610..0xfff30620 = 0x00000080 (5 words)
    emit(enc_sub_imm(7, 7, 1, set_flags=True))
    emit(enc_b(cave_va + len(insns) * 4, cave_va + loop_hue_idx * 4, link=False, cond=0x1))
    emit(enc_mov_imm(0, 0))
    emit(enc_str_post(0, 6, 4))      # 0xfff30624 = 0x00000000
    # r6 is now 0xfff30628!
    emit(enc_ldr_post(0, 5, 4))
    emit(enc_str_post(0, 6, 4))      # 0xfff30628 = tone_tint[0]
    emit(enc_ldr_post(0, 5, 4))
    emit(enc_str_post(0, 6, 4))      # 0xfff3062c = tone_tint[1]

    emit_mmio_block(0xFFF3063C, 1)   # 0xfff3063c = tone_fade
    emit_mmio_block(0xFFF30640, 2)   # 0xfff30640..0xfff30644 = bands[0..1] (capped at 0xfff30644!)

    # 5. Epilogue: restore 10 regs and tail-call unlock_a4a8f8
    mark("exit")
    emit(enc_ldmia_sp(SAVE_MASK))
    tail_pc = cave_va + len(insns) * 4
    emit(enc_b(tail_pc, UNLOCK_FN_VA, link=False, cond=0xE))

    for idx, label, cond in fixups:
        pc = cave_va + idx * 4
        tgt = cave_va + labels[label] * 4
        insns[idx] = enc_b(pc, tgt, link=False, cond=cond)

    code_bytes = struct.pack(f"<{len(insns)}I", *insns)
    require(len(code_bytes) <= 0x100, f"Hook code too large ({len(code_bytes)} B > 256 B)")
    return code_bytes.ljust(0x100, b"\x00")


def build_lut_tables(profiles_json: dict) -> bytes:
    out = bytearray()
    for _enum_val, name in SLOT_PROFILES:
        prof = profiles_json[name]
        w_400 = [int(x) & 0xFFFFFFFF for x in prof["0x400_matrix"]]
        w_500 = [int(x) & 0xFFFFFFFF for x in prof["0x500_tone"]]
        w_604 = [int(x) & 0xFFFFFFFF for x in prof["0x604_chroma"]]
        w_628 = [int(x) & 0xFFFFFFFF for x in prof["0x628_tone_tint"]]
        w_63c = [int(prof["0x63c_tone_fade"][0]) & 0xFFFFFFFF]
        w_640 = [int(x) & 0xFFFFFFFF for x in prof["0x640_bands"][:2]]

        require(len(w_400) == 6, f"{name}: expected 6 matrix words")
        require(len(w_500) == 16, f"{name}: expected 16 tone words")
        require(len(w_604) == 2, f"{name}: expected 2 chroma words")
        require(len(w_628) == 2, f"{name}: expected 2 tone_tint words")
        require(len(w_640) == 2, f"{name}: expected 2 band words")

        # 29 active words + 3 zero padding words = 32 words (128 B)
        slot_words = w_400 + w_500 + w_604 + w_628 + w_63c + w_640 + [0, 0, 0]
        require(len(slot_words) == 32, f"{name}: expected 32 slot words")
        out.extend(struct.pack("<32I", *slot_words))

    require(len(out) == 512, f"Expected 512-byte LUT, got {len(out)}")
    return bytes(out)


def main() -> int:
    fw = PAYLOAD_PATH.read_bytes()
    profiles = json.loads(JSON_PATH.read_text(encoding="utf-8"))

    sites = [
        ("Site A (isp_mmio_flush_a4adb0 Still half)", HOOK_SITE_A),
        ("Site B (0x009ed4bc Still ISP restore)", HOOK_SITE_B),
    ]
    site_patches = []
    for label, sva in sites:
        off = va_to_off(sva)
        orig = fw[off : off + 4]
        exp = struct.pack("<I", enc_b(sva, UNLOCK_FN_VA, link=True))
        require(orig == exp, f"{label} @ 0x{sva:08x} mismatch: {orig.hex()} != {exp.hex()}")
        pat = struct.pack("<I", enc_b(sva, CAVE_VA, link=True))
        site_patches.append((label, sva, orig, pat))

    cave_off = va_to_off(CAVE_VA)
    orig_cave = fw[cave_off : cave_off + CAVE_TOTAL_SIZE]
    require(len(orig_cave) == CAVE_TOTAL_SIZE, "orig_cave size mismatch")

    code_block = assemble_hook_code(CAVE_VA, LUT_BASE_VA)
    lut_block = build_lut_tables(profiles)
    patched_cave = code_block + lut_block
    require(len(patched_cave) == CAVE_TOTAL_SIZE, "patched_cave size mismatch")

    lines = [
        "# ============================================================================",
        "# Fujifilm FinePix X100 (Ver. 2.11) - Still ISP 4-in-1 FilmSim Hook v2.3",
        "# Adds Site B (0x009edb20), unified 0x00ffe478 gate, preserves WB 0x304,",
        "# resets residual B&W regs (0x540, 0x600, 0x60c..0x624), capped <= 0x644.",
        "# ============================================================================",
        "",
        "[[patch]]",
        "at_ms = 4050",
        f"address = 0x{CAVE_VA:08x}",
        f'original_hex = "{orig_cave.hex()}"',
        f'patched_hex = "{patched_cave.hex()}"',
        'reason = "Still ISP Hook v2.3 code + 4x32w LUT (0x00ffe478 gate, WB-safe, PROVIA hue/tone baseline)"',
        "",
    ]
    for label, sva, orig, pat in site_patches:
        lines += [
            "[[patch]]",
            "at_ms = 4050",
            f"address = 0x{sva:08x}",
            f'original_hex = "{orig.hex()}"',
            f'patched_hex = "{pat.hex()}"',
            f'reason = "Still Hook v2.3 {label}: BL unlock_a4a8f8 -> BL still_filmsim_hook (0x00a59804)"',
            "",
        ]

    OUT_TOML.write_text("\n".join(lines), encoding="utf-8")
    code_used = len(code_block.rstrip(b"\x00"))
    print(f"[OK] Wrote {OUT_TOML} (code={code_used} B / 256 B, {len(site_patches) + 1} patches)")
    for label, sva, orig, pat in site_patches:
        print(f"  {label}: 0x{sva:08x} ({orig.hex()} -> {pat.hex()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
