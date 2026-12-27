#!/usr/bin/env python3
"""
Build X100 Ver. 2.11 trilingual (EN / ZH-CN / JA) custom Film Simulation UI
test firmware (x100_211_4filmsim_v2.DAT) and matching emulator camera config
(x100_4filmsim_v2_camera.json).

- Read-only inputs:
    * firmware/FPUPDATE.DAT
    * x100_work/x100_4filmsim_hook_pack.toml (38 UI patches: 18 EN + 20 ZH-CN)
    * x100_work/x100_stock_camera.json
- In-place replaces the 4 MONO slots (IDs 6/7/8/9) across EN, ZH-CN, and JA:
    * ID 6 (MONO)     -> ACROS / 黑胶 / ACROS
    * ID 7 (MONO+R)   -> CLASSIC NEG. / 经典负片 / CLASSIC NEG
    * ID 8 (MONO+Ye)  -> ETERNA/CINEMA / 电影胶片 / ETERNA/CINEMA
    * ID 9 (MONO+G)   -> CLASSIC CHROME / 经典正片 / クラシッククローム
- Leaves PROVIA / Velvia / ASTIA / SEPIA and the ROM tone-curve table at RAM
  0x00912b84 (file_off 0x2aabcc) 100% untouched.
- WARNING: FOR EMULATOR VERIFICATION ONLY. DO NOT FLASH TO REAL CAMERA HARDWARE.
"""
import argparse
import hashlib
import json
import os
import sys
import tomllib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from x100_repack import HEADER_SIZE, repack_dat, verify_dat

ROOT = "/Volumes/cqy/x100逆向"
ORIG_DAT = f"{ROOT}/firmware/FPUPDATE.DAT"
HOOK_TOML = f"{ROOT}/x100_work/x100_4filmsim_hook_pack.toml"
STOCK_CAM_JSON = f"{ROOT}/x100_work/x100_stock_camera.json"

OUT_DAT = f"{ROOT}/x100_work/x100_211_4filmsim_v2.DAT"
OUT_CAM_JSON = f"{ROOT}/x100_work/x100_4filmsim_v2_camera.json"

# main_fw_part1 mapping used in x100_4filmsim_hook_pack.toml:
#   RAM 0x00770000 -> payload offset 0x00108048 => delta = 0x667fb8
RAM_TO_FILE_DELTA = 0x667FB8

# ROM 28-pt 14-bit tone curve table (4 entries * 0x48 = 0x120 bytes)
TONE_TABLE_RAM = 0x00912B84
TONE_TABLE_OFF = TONE_TABLE_RAM - RAM_TO_FILE_DELTA  # 0x2aabcc
TONE_TABLE_LEN = 4 * 0x48

# Japanese (日本語) UI patches at verified raw payload offsets.
# Each tuple: (name, file_off, slot_bytes, orig_text, new_text)
# slot_bytes is the exact 4-byte-aligned string slot before the next string or
# metadata pointer; every replacement must leave >= 2 bytes of UTF-16LE NUL.
JA_UI_PATCHES = [
    # 4 short menu names (0xfee1f4..0xfee288)
    ("JA_short_mono",     0xFEE1F4, 12, "モノクロ",             "ACROS"),
    ("JA_short_mono_r",   0xFEE21C, 24, "モノクロ+Rフィルター",   "CLASSIC NEG"),
    ("JA_short_mono_ye",  0xFEE250, 28, "モノクロ+Yeフィルター",  "ETERNA/CINEMA"),
    ("JA_short_mono_g",   0xFEE288, 24, "モノクロ+Gフィルター",   "クラシッククローム"),
    # ID 6 (ACROS) help titles & description
    ("JA_help_mono_t1",   0xFEBC4C, 12, "モノクロ",             "ACROS"),
    ("JA_help_mono_t2",   0xFEBC64, 12, "モノクロ",             "ACROS"),
    ("JA_help_mono_d1",   0xFEBC7C, 24, "モノクロで表現します",   "豊かな階調の黒白表現"),
    # ID 7 (CLASSIC NEG) help title & description lines
    ("JA_help_mono_r_t1", 0xFEBCC0, 24, "モノクロ+Rフィルター",   "CLASSIC NEG"),
    ("JA_help_mono_r_d1", 0xFEBCE4, 24, "コントラストを強調し、", "メリハリある階調と、"),
    ("JA_help_mono_r_d2", 0xFEBCFC, 20, "青空が濃くなります",     "ネガ調の色彩表現"),
    # ID 8 (ETERNA/CINEMA) help title & description lines
    ("JA_help_mono_ye_t1", 0xFEBD48, 28, "モノクロ+Yeフィルター", "ETERNA/CINEMA"),
    ("JA_help_mono_ye_d1", 0xFEBD70, 16, "コントラストを",        "映画のような"),
    ("JA_help_mono_ye_d2", 0xFEBD80, 20, "やや強調し、青空が",    "落ち着いた発色と"),
    ("JA_help_mono_ye_d3", 0xFEBD94, 20, "少し濃くなります",      "豊かな暗部階調"),
    # ID 9 (CLASSIC CHROME) help title & description lines
    ("JA_help_mono_g_t1", 0xFEBDEC, 24, "モノクロ+Gフィルター",   "クラシッククローム"),
    ("JA_help_mono_g_d1", 0xFEBE10, 24, "唇、肌の調子を出し、",   "落ち着いた発色と、"),
    ("JA_help_mono_g_d2", 0xFEBE28, 16, "ポートレートに",         "硬調な階調の"),
    ("JA_help_mono_g_d3", 0xFEBE38, 12, "適します",               "紀実表現"),
]

# Expected trilingual short menu names for explicit verification
EXPECTED_SHORT_NAMES = [
    # EN
    ("EN", "ID6/ACROS",          0x10034B4, 20, "ACROS"),
    ("EN", "ID7/CLASSIC_NEG",    0x10034E8, 38, "CLASSIC NEG."),
    ("EN", "ID8/ETERNA",         0x100352C, 40, "ETERNA/CINEMA"),
    ("EN", "ID9/CLASSIC_CHROME", 0x1003574, 38, "CLASSIC CHROME"),
    # ZH-CN
    ("ZH-CN", "ID6/ACROS",          0x10519B4,  4, "黑胶"),
    ("ZH-CN", "ID7/CLASSIC_NEG",    0x10519D8, 12, "经典负片"),
    ("ZH-CN", "ID8/ETERNA",         0x1051A04, 12, "电影胶片"),
    ("ZH-CN", "ID9/CLASSIC_CHROME", 0x1051A30, 12, "经典正片"),
    # JA
    ("JA", "ID6/ACROS",          0xFEE1F4, 12, "ACROS"),
    ("JA", "ID7/CLASSIC_NEG",    0xFEE21C, 24, "CLASSIC NEG"),
    ("JA", "ID8/ETERNA",         0xFEE250, 28, "ETERNA/CINEMA"),
    ("JA", "ID9/CLASSIC_CHROME", 0xFEE288, 24, "クラシッククローム"),
]


def encode_utf16le_slot(text: str, slot_bytes: int, require_nul: bool = True) -> bytes:
    raw = text.encode("utf-16-le")
    min_pad = 2 if require_nul else 0
    if len(raw) + min_pad > slot_bytes:
        raise ValueError(
            f"String {text!r} ({len(raw)}B + {min_pad}B NUL) exceeds {slot_bytes}B slot"
        )
    return raw + b"\x00" * (slot_bytes - len(raw))


def decode_dat_payload(dat_path: str) -> bytes:
    with open(dat_path, "rb") as f:
        raw = f.read()
    inv_table = bytes(range(255, -1, -1))
    return raw[HEADER_SIZE:].translate(inv_table)


def collect_patches():
    """Return list of dicts: {lang, name, file_off, orig_bytes, new_bytes}."""
    patches = []

    # 1. EN & ZH-CN from x100_4filmsim_hook_pack.toml (read-only)
    with open(HOOK_TOML, "rb") as f:
        toml_data = tomllib.load(f)

    for entry in toml_data["patch"]:
        reason = entry.get("reason", "")
        if not reason.startswith("UI "):
            continue
        file_off = entry["address"] - RAM_TO_FILE_DELTA
        orig_bytes = bytes.fromhex(entry["original_hex"])
        new_bytes = bytes.fromhex(entry["patched_hex"])
        if len(orig_bytes) != len(new_bytes):
            raise ValueError(f"Length mismatch in TOML patch {reason}")
        if "EN_" in reason:
            lang = "EN"
        elif "ZH_" in reason:
            lang = "ZH-CN"
        else:
            raise ValueError(f"Cannot classify language for TOML patch: {reason}")
        patches.append(
            {
                "lang": lang,
                "name": reason,
                "file_off": file_off,
                "orig_bytes": orig_bytes,
                "new_bytes": new_bytes,
            }
        )

    # 2. JA (日本語) from JA_UI_PATCHES
    for name, file_off, slot_bytes, orig_text, new_text in JA_UI_PATCHES:
        orig_bytes = encode_utf16le_slot(orig_text, slot_bytes, require_nul=True)
        new_bytes = encode_utf16le_slot(new_text, slot_bytes, require_nul=True)
        patches.append(
            {
                "lang": "JA",
                "name": name,
                "file_off": file_off,
                "orig_bytes": orig_bytes,
                "new_bytes": new_bytes,
            }
        )

    # Verify no overlapping patch ranges
    sorted_p = sorted(patches, key=lambda p: p["file_off"])
    for a, b in zip(sorted_p, sorted_p[1:]):
        if a["file_off"] + len(a["orig_bytes"]) > b["file_off"]:
            raise ValueError(
                f"Overlapping patches: {a['name']} @ 0x{a['file_off']:x} "
                f"and {b['name']} @ 0x{b['file_off']:x}"
            )

    return patches


def build():
    patches = collect_patches()
    decoded = bytearray(decode_dat_payload(ORIG_DAT))

    counts = {"EN": 0, "ZH-CN": 0, "JA": 0}
    for p in patches:
        off = p["file_off"]
        n = len(p["orig_bytes"])
        actual = bytes(decoded[off : off + n])
        if actual != p["orig_bytes"]:
            raise ValueError(
                f"Original bytes mismatch for {p['name']} @ 0x{off:06x}:\n"
                f"  expected: {p['orig_bytes'].hex()}\n"
                f"  actual:   {actual.hex()}"
            )
        decoded[off : off + n] = p["new_bytes"]
        counts[p["lang"]] += 1

    new_cksum = repack_dat(ORIG_DAT, bytes(decoded), OUT_DAT)

    with open(STOCK_CAM_JSON, "r", encoding="utf-8") as f:
        cam_cfg = json.load(f)
    cam_cfg["firmware_files"]["update"] = OUT_DAT
    with open(OUT_CAM_JSON, "w", encoding="utf-8") as f:
        json.dump(cam_cfg, f, indent=2, ensure_ascii=False)
        f.write("\n")

    print(
        f"Built {OUT_DAT} (Type-3 checksum: 0x{new_cksum:08x}) with "
        f"{sum(counts.values())} UI patches: "
        f"EN={counts['EN']}, ZH-CN={counts['ZH-CN']}, JA={counts['JA']}"
    )
    print(f"Wrote {OUT_CAM_JSON}")


def verify() -> bool:
    print("\n=== Verifying x100_211_4filmsim_v2.DAT ===")
    if not verify_dat(OUT_DAT):
        print("FAIL: Type-3 header/checksum verification failed.")
        return False

    orig_pay = decode_dat_payload(ORIG_DAT)
    new_pay = decode_dat_payload(OUT_DAT)
    assert len(orig_pay) == len(new_pay), "Payload length mismatch"

    # 1. Verify ROM tone curve table (0x00912b84) is 100% untouched
    assert (
        orig_pay[TONE_TABLE_OFF : TONE_TABLE_OFF + TONE_TABLE_LEN]
        == new_pay[TONE_TABLE_OFF : TONE_TABLE_OFF + TONE_TABLE_LEN]
    ), "FAIL: ROM tone curve table 0x00912b84 was modified!"
    print(
        f"[OK] ROM tone-curve table @ RAM 0x{TONE_TABLE_RAM:08x} "
        f"(file 0x{TONE_TABLE_OFF:06x}, {TONE_TABLE_LEN}B) is 100% identical."
    )

    # 2. Verify stock 4 color/sepia film sims (PROVIA/Velvia/ASTIA/SEPIA) untouched
    # Note: PROVIA/Velvia/ASTIA logos use custom PUA glyphs right before /STANDARD, /VIVID, /SOFT.
    stock_checks = [
        ("EN PROVIA/Velvia/ASTIA block", 0x100341C, 0x10034A8),
        ("EN SEPIA",                     0x10035AC, 0x10035D0),
        ("ZH PROVIA/Velvia/ASTIA block", 0x1051930, 0x10519A8),
        ("ZH SEPIA",                     0x1051A50, 0x1051A70),
        ("JA PROVIA/Velvia/ASTIA block", 0xFEE164,  0xFEE1E8),
        ("JA SEPIA",                     0xFEE2B0,  0xFEE2D0),
    ]
    for desc, start, end in stock_checks:
        assert orig_pay[start:end] == new_pay[start:end], (
            f"FAIL: Stock color/sepia region {desc} (0x{start:06x}..0x{end:06x}) modified!"
        )
    for label in ("/STANDARD", "/VIVID", "/SOFT", "SEPIA", "/标准", "/鲜艳", "/柔和", "棕褐色", "/スタンダード", "/ビビッド", "/ソフト", "セピア"):
        needle = label.encode("utf-16-le")
        orig_cnt = orig_pay.count(needle)
        new_cnt = new_pay.count(needle)
        assert orig_cnt > 0 and orig_cnt == new_cnt, (
            f"FAIL: Stock label {label} count changed ({orig_cnt} -> {new_cnt})"
        )
    print("[OK] Stock 4 color/sepia regions (PROVIA/Velvia/ASTIA/SEPIA in EN/ZH-CN/JA) 100% identical.")

    # 3. Verify exact diff isolation: ZERO bytes changed outside the 56 patch slots
    patches = collect_patches()
    allowed = bytearray(len(orig_pay))
    for p in patches:
        off = p["file_off"]
        n = len(p["orig_bytes"])
        allowed[off : off + n] = b"\x01" * n
        # Verify patched content matches expected
        assert new_pay[off : off + n] == p["new_bytes"], (
            f"FAIL: Patched bytes mismatch at {p['name']} @ 0x{off:06x}"
        )
        # Verify UTF-16LE NUL termination right after (or inside) every patched slot
        # TOML slots sometimes cover exact character bytes with NUL immediately after
        slot_with_tail = new_pay[off : off + n + 2]
        assert (
            new_pay[off + n - 2 : off + n] == b"\x00\x00"
            or slot_with_tail[-2:] == b"\x00\x00"
        ), f"FAIL: Missing UTF-16LE NUL terminator for {p['name']} @ 0x{off:06x}"
        # Verify adjacent 4 bytes before and after non-contiguous metadata headers
        if p["lang"] == "JA" and p["name"].startswith("JA_short_"):
            assert (
                orig_pay[off - 4 : off] == new_pay[off - 4 : off]
                and orig_pay[off + n : off + n + 8] == new_pay[off + n : off + n + 8]
            ), f"FAIL: Adjacent metadata corrupted around {p['name']} @ 0x{off:06x}"

    # Fast byte-level diff check across entire 33.85 MB payload
    diff_outside = 0
    total_diff_bytes = 0
    for idx, (b0, b1) in enumerate(zip(orig_pay, new_pay)):
        if b0 != b1:
            total_diff_bytes += 1
            if not allowed[idx]:
                diff_outside += 1
    assert diff_outside == 0, f"FAIL: {diff_outside} bytes changed outside patch slots!"
    print(
        f"[OK] Exact diff isolation passed: {total_diff_bytes} modified bytes across "
        f"{len(patches)} slots, 0 stray/out-of-bounds byte modifications."
    )

    # 4. Verify all 3 languages' 4 new short menu names
    print("[OK] Trilingual 4 new Film Simulation short names:")
    for lang, slot_id, off, n, expected in EXPECTED_SHORT_NAMES:
        raw_str = new_pay[off : off + n].decode("utf-16-le").split("\x00", 1)[0]
        assert raw_str == expected, (
            f"FAIL: {lang} {slot_id} @ 0x{off:06x} = {raw_str!r}, expected {expected!r}"
        )
        print(f"  {lang:5s} | {slot_id:18s} @ 0x{off:06x} -> {raw_str!r}")

    # 5. Verify camera.json
    with open(OUT_CAM_JSON, "r", encoding="utf-8") as f:
        cam_cfg = json.load(f)
    assert cam_cfg.get("body") == "x100"
    assert cam_cfg.get("firmware") == "x100-211"
    assert cam_cfg.get("firmware_files", {}).get("update") == OUT_DAT
    print(f"[OK] {OUT_CAM_JSON} valid and points to {OUT_DAT}.")

    # 6. Print SHA-256 of output DAT
    with open(OUT_DAT, "rb") as f:
        sha256 = hashlib.sha256(f.read()).hexdigest()
    print(f"[OK] Output DAT SHA-256: {sha256}")
    return True


def main():
    parser = argparse.ArgumentParser(description="Build/verify X100 4-filmsim v2 DAT")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Only verify existing output DAT and camera.json without rebuilding",
    )
    args = parser.parse_args()

    if not args.verify:
        build()
    ok = verify()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
