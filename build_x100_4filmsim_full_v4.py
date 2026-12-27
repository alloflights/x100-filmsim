#!/usr/bin/env python3
"""
Build and verify `x100_211_4filmsim_full_v4.DAT` (UI v2 + Still Hook v2.3 + LiveView Hook v2.3).
Explicit require() checks (safe under python3 -O).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path("/Volumes/cqy/x100逆向")
sys.path.insert(0, str(ROOT / "x100_work"))
import x100_repack  # noqa: E402

STOCK_DAT = ROOT / "firmware" / "FPUPDATE.DAT"
V2_UI_DAT = ROOT / "x100_work" / "x100_211_4filmsim_v2.DAT"
STILL_V23_TOML = ROOT / "x100_work" / "x100_4filmsim_isp_hook_v23.toml"
LV_V23_TOML = ROOT / "x100_work" / "x100_4filmsim_liveview_hook_v23.toml"
OUT_DAT = ROOT / "x100_work" / "x100_211_4filmsim_full_v4.DAT"
STOCK_CAM_JSON = ROOT / "x100_work" / "x100_stock_camera.json"
OUT_CAM_JSON = ROOT / "x100_work" / "x100_4filmsim_full_v4_camera.json"

BASE_VA = 0x00770000
BASE_OFF = 0x00108048
ROM_TONE_CURVE_VA = 0x00912B84
ROM_TONE_CURVE_LEN = 4096
OLD_V1_DATA_CAVE_VA = 0x00DE6000
OLD_V1_DATA_CAVE_LEN = 1024


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"[FAIL] {msg}")


def va_to_payload_off(va: int) -> int:
    return va - BASE_VA + BASE_OFF


def decode_dat_payload(dat_path: pathlib.Path) -> bytes:
    raw = dat_path.read_bytes()
    return bytes(b ^ 0xFF for b in raw[x100_repack.HEADER_SIZE :])


def parse_hook_toml(path: pathlib.Path) -> list[dict]:
    txt = path.read_text(encoding="utf-8")
    patches = []
    for blk in txt.split("[[patch]]")[1:]:
        addr_m = re.search(r"address\s*=\s*(0x[0-9a-fA-F]+|\d+)", blk)
        orig_m = re.search(r'original_hex\s*=\s*"([0-9a-fA-F]+)"', blk)
        pat_m = re.search(r'patched_hex\s*=\s*"([0-9a-fA-F]+)"', blk)
        require(bool(addr_m and orig_m and pat_m), f"Malformed patch block in {path.name}")
        va = int(addr_m.group(1), 0)
        orig = bytes.fromhex(orig_m.group(1))
        pat = bytes.fromhex(pat_m.group(1))
        require(len(orig) == len(pat), f"Patch length mismatch at 0x{va:08x}")
        patches.append({
            "va": va,
            "payload_off": va_to_payload_off(va),
            "size": len(pat),
            "original": orig,
            "patched": pat,
        })
    return patches


def find_diff_byte_indices(a: bytes, b: bytes) -> list[int]:
    require(len(a) == len(b), f"Payload length mismatch: {len(a)} vs {len(b)}")
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def build() -> None:
    stock_pay = decode_dat_payload(STOCK_DAT)
    ui_pay = decode_dat_payload(V2_UI_DAT)
    ui_diffs = set(find_diff_byte_indices(stock_pay, ui_pay))

    still_patches = parse_hook_toml(STILL_V23_TOML)
    lv_patches = parse_hook_toml(LV_V23_TOML)
    require(len(still_patches) == 3, f"Expected 3 Still v2.3 patches, got {len(still_patches)}")
    require(len(lv_patches) == 4, f"Expected 4 LV v2.3 patches, got {len(lv_patches)}")

    out_pay = bytearray(ui_pay)
    seen_ranges: set[int] = set(ui_diffs)
    for p in still_patches + lv_patches:
        s, e = p["payload_off"], p["payload_off"] + p["size"]
        require(0 <= s < e <= len(out_pay), f"Patch 0x{p['va']:08x} out of bounds")
        require(bytes(out_pay[s:e]) == p["original"], f"original_hex mismatch at 0x{p['va']:08x}")
        require(not seen_ranges.intersection(range(s, e)), f"Patch overlap at 0x{p['va']:08x}")
        seen_ranges.update(range(s, e))
        out_pay[s:e] = p["patched"]

    new_cksum = x100_repack.repack_dat(str(V2_UI_DAT), bytes(out_pay), str(OUT_DAT))
    sha = hashlib.sha256(OUT_DAT.read_bytes()).hexdigest()

    cam_cfg = json.loads(STOCK_CAM_JSON.read_text(encoding="utf-8"))
    cam_cfg["firmware_files"]["update"] = str(OUT_DAT)
    OUT_CAM_JSON.write_text(json.dumps(cam_cfg, indent=2) + "\n", encoding="utf-8")

    print(f"[OK] Built {OUT_DAT}")
    print(f"     SHA-256         : {sha}")
    print(f"     Type-3 Checksum : 0x{new_cksum:08x}")
    print(f"[OK] Built {OUT_CAM_JSON}")


def verify() -> None:
    print("=== Running Offline Verification (full_v4.DAT --verify) ===")
    require(bool(x100_repack.verify_dat(str(OUT_DAT))), "Type-3 checksum verification FAILED")

    stock_pay = decode_dat_payload(STOCK_DAT)
    ui_pay = decode_dat_payload(V2_UI_DAT)
    v4_pay = decode_dat_payload(OUT_DAT)
    ui_diffs = set(find_diff_byte_indices(stock_pay, ui_pay))
    v4_diffs = set(find_diff_byte_indices(stock_pay, v4_pay))

    still_patches = parse_hook_toml(STILL_V23_TOML)
    lv_patches = parse_hook_toml(LV_V23_TOML)
    hook_allowed: set[int] = set()
    for p in still_patches + lv_patches:
        s, e = p["payload_off"], p["payload_off"] + p["size"]
        require(0 <= s < e <= len(v4_pay), f"Out-of-bounds patch 0x{p['va']:08x}")
        require(v4_pay[s:e] == p["patched"], f"Patched bytes mismatch at 0x{p['va']:08x}")
        require(stock_pay[s:e] == p["original"], f"Stock original_hex mismatch at 0x{p['va']:08x}")
        require(not ui_diffs.intersection(range(s, e)), f"UI/Hook overlap at 0x{p['va']:08x}")
        require(not hook_allowed.intersection(range(s, e)), f"Hook/Hook overlap at 0x{p['va']:08x}")
        hook_allowed.update(range(s, e))

    unauthorized = v4_diffs - (ui_diffs | hook_allowed)
    require(not unauthorized, f"Found {len(unauthorized)} unauthorized diff bytes")
    for idx in ui_diffs:
        require(v4_pay[idx] == ui_pay[idx], f"UI diff byte altered at 0x{idx:08x}")

    rom_off = va_to_payload_off(ROM_TONE_CURVE_VA)
    require(v4_pay[rom_off : rom_off + ROM_TONE_CURVE_LEN] == stock_pay[rom_off : rom_off + ROM_TONE_CURVE_LEN], "ROM tone table modified")
    cave_off = va_to_payload_off(OLD_V1_DATA_CAVE_VA)
    require(v4_pay[cave_off : cave_off + OLD_V1_DATA_CAVE_LEN] == stock_pay[cave_off : cave_off + OLD_V1_DATA_CAVE_LEN], "Old v1 cave modified")

    cam_cfg = json.loads(OUT_CAM_JSON.read_text(encoding="utf-8"))
    require(cam_cfg.get("body") == "x100" and cam_cfg.get("firmware") == "x100-211", "Camera config identity mismatch")
    require(pathlib.Path(cam_cfg["firmware_files"]["update"]).resolve() == OUT_DAT.resolve(), "Camera config path mismatch")

    print(f"[PASS] Total diff bytes vs FPUPDATE.DAT: {len(v4_diffs)} B (UI={len(ui_diffs)} B, Hooks={len(v4_diffs - ui_diffs)} B, 0 unauthorized)")
    print("ALL FULL_V4 OFFLINE VERIFICATION CHECKS PASSED.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build and verify X100 4-FilmSim Full v4 DAT (v2.3 hooks)")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        verify()
    else:
        build()
        verify()


if __name__ == "__main__":
    main()
