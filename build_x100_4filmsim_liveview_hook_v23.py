#!/usr/bin/env python3
"""
Build X100 (fw 2.11) Live View 4-in-1 FilmSim Hook v2.3 TOML.

v2.3 vs v2.2:
  - Adds 3rd Live View hook site at 0x009edb2c (BL unlock_a4a8f8(0x200) inside
    0x009ed4bc, the EVF/LCD/OVF eye-sensor & pipeline-restore path) alongside
    0x00a4ada0 (liveview_isp_flush_a4acdc) and 0x00a4ae18 (isp_mmio_flush_a4adb0).
  - Keeps WB-invariant static BSS enum guard *(u32*)0x00ffe478 in {7,8,9,10},
    30-word Live View MMIO write (0xfff21118..0xfff21260), SP%8==0, 0-write
    passthrough for all stock film simulations.
  - Explicit require() checks (safe under python3 -O).
"""
from __future__ import annotations

import json
import pathlib
import struct

ROOT = pathlib.Path("/Volumes/cqy/x100逆向")
PAYLOAD_PATH = ROOT / "firmware" / "x100_211_payload.bin"
FILMSIMS_JSON = ROOT / "x100_work" / "x100_custom_filmsims.json"
OUT_TOML = ROOT / "x100_work" / "x100_4filmsim_liveview_hook_v23.toml"

RAM_BASE = 0x00770000
PAY_START = 0x00108048
FLASH_HEADER_DELTA = 0x48

HOOK_VA = 0x009F4640
TABLE_VA = 0x009F4740
CAVE_SIZE = 0x300

HOOK_SITE_A = 0x00A4ADA0  # liveview_isp_flush_a4acdc -> BL 0x00a4a8f8
HOOK_SITE_B = 0x00A4AE18  # isp_mmio_flush_a4adb0 (LV half) -> BL 0x00a4a8f8
HOOK_SITE_C = 0x009EDB2C  # 0x009ed4bc (EVF/OVF eye-sensor / ISP restore LV) -> BL 0x00a4a8f8
UNLOCK_FN_VA = 0x00A4A8F8

SLOT_ORDER = [
    (7, "ACROS"),
    (8, "CLASSIC_NEG"),
    (9, "ETERNA"),
    (10, "CLASSIC_CHROME"),
]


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
    insns: list[int] = []

    def cur_pc() -> int:
        return HOOK_VA + len(insns) * 4

    # 0. Prologue: stmdb sp!, {r0-r7, r12, lr} (10 regs = 40 B, SP % 8 == 0)
    insns.append(0xE92D50FF)

    # 1. WB-invariant static BSS enum guard: *(u32*)0x00ffe478 in {7, 8, 9, 10}
    insns.append(enc_movw(2, 0xE478))
    insns.append(enc_movt(2, 0x00FF))
    insns.append(enc_ldr_imm(3, 2, 0))
    insns.append(enc_sub_imm(3, 3, 7))
    insns.append(enc_cmp_imm(3, 3))
    bhi_guard_idx = len(insns)
    insns.append(0)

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
    insns.append(enc_b(cur_pc(), loop_mat_va, link=False, cond=0x1))

    # 4. Write 16 words -> 0xfff2115c..0xfff21198 (28-pt Bezier tone curve)
    insns.append(enc_movw(6, 0x115C))
    insns.append(enc_movt(6, 0xFFF2))
    insns.append(enc_mov_imm(7, 16))
    loop_tone_va = cur_pc()
    insns.append(enc_ldr_post(0, 5, 4))
    insns.append(enc_str_post(0, 6, 4))
    insns.append(enc_sub_imm(7, 7, 1, s=True))
    insns.append(enc_b(cur_pc(), loop_tone_va, link=False, cond=0x1))

    # 5. Write 2 words -> 0xfff21210..0xfff21214 (2x2 chroma matrix)
    insns.append(enc_movw(6, 0x1210))
    insns.append(enc_movt(6, 0xFFF2))
    insns.append(enc_ldr_post(0, 5, 4))
    insns.append(enc_str_post(0, 6, 4))
    insns.append(enc_ldr_post(0, 5, 4))
    insns.append(enc_str_post(0, 6, 4))

    # 6. Skip 2 reserved tone_tint words in 32-word table
    insns.append(enc_add_imm(5, 5, 8))

    # 7. Write 6 words -> 0xfff2124c..0xfff21260 (luma bounds + 5 luma chroma bands)
    insns.append(enc_movw(6, 0x124C))
    insns.append(enc_movt(6, 0xFFF2))
    insns.append(enc_mov_imm(7, 6))
    loop_band_va = cur_pc()
    insns.append(enc_ldr_post(0, 5, 4))
    insns.append(enc_str_post(0, 6, 4))
    insns.append(enc_sub_imm(7, 7, 1, s=True))
    insns.append(enc_b(cur_pc(), loop_band_va, link=False, cond=0x1))

    # 8. Epilogue (.passthrough): ldmia sp!, {r0-r7, r12, lr} ; b 0x00a4a8f8
    passthrough_va = cur_pc()
    insns[bhi_guard_idx] = enc_b(HOOK_VA + bhi_guard_idx * 4, passthrough_va, link=False, cond=0x8)
    insns.append(0xE8BD50FF)
    insns.append(enc_b(cur_pc(), UNLOCK_FN_VA, link=False, cond=0xE))

    code = b"".join(struct.pack("<I", w) for w in insns)
    require(len(code) <= 0x100, f"Hook code too large: {len(code)} bytes")
    return code + b"\x00" * (0x100 - len(code))


def build_lut_tables(filmsims: dict) -> bytes:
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

    sites = [
        ("Site A (liveview_isp_flush_a4acdc)", HOOK_SITE_A),
        ("Site B (isp_mmio_flush_a4adb0 LV half)", HOOK_SITE_B),
        ("Site C (0x009ed4bc EVF/OVF eye-sensor LV restore)", HOOK_SITE_C),
    ]
    site_patches = []
    for label, sva in sites:
        orig = pay[va_to_payload_off(sva) : va_to_payload_off(sva) + 4]
        exp = struct.pack("<I", enc_b(sva, UNLOCK_FN_VA, link=True))
        require(orig == exp, f"{label} @ 0x{sva:08x} mismatch: {orig.hex()} != {exp.hex()}")
        pat = struct.pack("<I", enc_b(sva, HOOK_VA, link=True))
        require(sva not in (0x00A4AEB8, 0x009EDB20), f"LV site 0x{sva:08x} collides with Still site")
        site_patches.append((label, sva, orig, pat))

    orig_cave = pay[va_to_payload_off(HOOK_VA) : va_to_payload_off(HOOK_VA) + CAVE_SIZE]
    patch_cave = assemble_lv_hook() + build_lut_tables(filmsims)
    require(len(orig_cave) == CAVE_SIZE and len(patch_cave) == CAVE_SIZE, "Cave size mismatch")
    require(not (HOOK_VA < 0x00A59B04 and HOOK_VA + CAVE_SIZE > 0x00A59804), "Cave overlaps Still Hook")

    def off_comment(va: int) -> str:
        po = va_to_payload_off(va)
        return f"VA 0x{va:08x} | payload_off=0x{po:06x} | PR#1422 native_flash_off=0x{po - FLASH_HEADER_DELTA:06x}"

    toml_lines = [
        "# ============================================================================",
        "# Fujifilm FinePix X100 (Ver. 2.11) - Live View 4-in-1 FilmSim Hook v2.3",
        "# Adds Site C (0x009edb2c) for EVF/LCD/OVF eye-sensor & ISP restore path.",
        "# Guard: WB-invariant static BSS enum *(u32*)0x00ffe478 in {7,8,9,10}.",
        "# ============================================================================",
        f"# Code+LUT cave: {off_comment(HOOK_VA)} (768 B)",
        "",
        "[[patch]]",
        "at_ms = 4050",
        f"address = 0x{HOOK_VA:08x}",
        f'original_hex = "{orig_cave.hex()}"',
        f'patched_hex = "{patch_cave.hex()}"',
        'reason = "Live View 4-in-1 FilmSim Hook v2.3 code + 4x32w LUT (0x00ffe478 enum guard, 30w 0xfff21xxx)"',
        "",
    ]
    for label, sva, orig, pat in site_patches:
        toml_lines += [
            "[[patch]]",
            "at_ms = 4050",
            f"address = 0x{sva:08x}",
            f'original_hex = "{orig.hex()}"',
            f'patched_hex = "{pat.hex()}"',
            f'reason = "LV Hook v2.3 {label}: BL unlock_a4a8f8 -> BL lv_filmsim_hook (0x009f4640)"',
            "",
        ]

    OUT_TOML.write_text("\n".join(toml_lines), encoding="utf-8")
    print(f"[OK] Wrote {OUT_TOML} ({OUT_TOML.stat().st_size} bytes, {len(site_patches) + 1} patches)")
    for label, sva, orig, pat in site_patches:
        print(f"  {label}: 0x{sva:08x} ({orig.hex()} -> {pat.hex()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
