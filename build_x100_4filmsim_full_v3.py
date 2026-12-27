#!/usr/bin/env python3
"""
build_x100_4filmsim_full_v3.py

Merges:
  - 56 trilingual (EN/ZH-CN/JA) UI strings + Still ISP Hook v2 (0x00a4aeb8 -> 0x00a59804)
    from `x100_work/x100_211_4filmsim_full_v2.DAT`
  - Live View 4-in-1 ISP Hook v2.1 (0x00a4ada0, 0x00a4ae18, 0x009f4640..0x009f493f)
    from `x100_work/x100_4filmsim_liveview_hook_v2.toml`
into a single verified Type-3 firmware package:
  - `x100_work/x100_211_4filmsim_full_v3.DAT`
  - `x100_work/x100_4filmsim_full_v3_camera.json`

Usage:
  python3 x100_work/build_x100_4filmsim_full_v3.py           # build DAT + camera.json
  python3 x100_work/build_x100_4filmsim_full_v3.py --verify  # full offline verification vs FPUPDATE.DAT

NOTE: Offline emulator verification only. Does NOT flash any camera hardware.
All safety checks use explicit `require()` (no `assert`) so `python3 -O` cannot bypass them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "x100_work"))
import x100_repack  # noqa: E402

STOCK_DAT = ROOT / "firmware" / "FPUPDATE.DAT"
FULL_V2_DAT = ROOT / "x100_work" / "x100_211_4filmsim_full_v2.DAT"
LV_HOOK_V2_TOML = ROOT / "x100_work" / "x100_4filmsim_liveview_hook_v2.toml"
STOCK_CAM_JSON = ROOT / "x100_work" / "x100_stock_camera.json"

OUT_DAT = ROOT / "x100_work" / "x100_211_4filmsim_full_v3.DAT"
OUT_CAM_JSON = ROOT / "x100_work" / "x100_4filmsim_full_v3_camera.json"

BASE_VA = 0x00770000
BASE_OFF = 0x00108048
FLASH_HDR_DELTA = 0x48  # payload_off - native_flash_off

# Reference stock regions that MUST remain 100% untouched
ROM_TONE_CURVE_VA = 0x00912B84
ROM_TONE_CURVE_LEN = 0x1000
OLD_V1_DATA_CAVE_VA = 0x00DE6000
OLD_V1_DATA_CAVE_LEN = 768


def require(cond: bool, msg: str) -> None:
    """Always-on safety check (immune to `python3 -O`)."""
    if not cond:
        raise SystemExit(f"[FAIL] {msg}")


def va_to_payload_off(va: int) -> int:
    return va - BASE_VA + BASE_OFF


def decode_dat_payload(dat_path: pathlib.Path) -> bytes:
    raw = dat_path.read_bytes()
    inv_table = bytes(range(255, -1, -1))
    return raw[x100_repack.HEADER_SIZE :].translate(inv_table)


def parse_hook_toml(path: pathlib.Path) -> list[dict]:
    txt = path.read_text(encoding="utf-8")
    blocks = txt.split("[[patch]]")[1:]
    patches = []
    for blk in blocks:
        addr_m = re.search(r"address\s*=\s*(\d+|0x[0-9a-fA-F]+)", blk)
        orig_m = re.search(r'original_hex\s*=\s*"([0-9a-fA-F]+)"', blk)
        pat_m = re.search(r'patched_hex\s*=\s*"([0-9a-fA-F]+)"', blk)
        reason_m = re.search(r'reason\s*=\s*"([^"]*)"', blk)
        require(bool(addr_m and orig_m and pat_m), f"Malformed patch block:\n{blk}")
        va = int(addr_m.group(1), 0)
        orig = bytes.fromhex(orig_m.group(1))
        pat = bytes.fromhex(pat_m.group(1))
        require(len(orig) == len(pat), f"original_hex/patched_hex length mismatch at 0x{va:08x}")
        off = va_to_payload_off(va)
        patches.append(
            {
                "va": va,
                "payload_off": off,
                "native_flash_off": off - FLASH_HDR_DELTA,
                "size": len(pat),
                "original": orig,
                "patched": pat,
                "reason": reason_m.group(1) if reason_m else "",
            }
        )
    return patches


def find_diff_byte_indices(a: bytes, b: bytes) -> list[int]:
    require(len(a) == len(b), f"Payload length mismatch: {len(a)} vs {len(b)}")
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def build() -> None:
    stock_pay = decode_dat_payload(STOCK_DAT)
    v2_full_pay = decode_dat_payload(FULL_V2_DAT)
    lv_patches = parse_hook_toml(LV_HOOK_V2_TOML)
    require(len(lv_patches) == 3, f"Expected 3 LiveView Hook v2 patches, got {len(lv_patches)}")

    # Existing diff bytes in full_v2.DAT (56 trilingual UI + Still ISP Hook v2)
    v2_diff_indices = set(find_diff_byte_indices(stock_pay, v2_full_pay))

    out_pay = bytearray(v2_full_pay)
    lv_seen: set[int] = set()
    for p in lv_patches:
        s, e = p["payload_off"], p["payload_off"] + p["size"]
        require(0 <= s < e <= len(out_pay), f"Patch 0x{p['va']:08x} out of bounds!")
        # 1. Enforce 100% original_hex match against full_v2 (and stock)
        actual = bytes(out_pay[s:e])
        require(
            actual == p["original"],
            f"original_hex mismatch at VA 0x{p['va']:08x} (payload_off 0x{s:08x})!",
        )
        # 2. Enforce zero overlap with full_v2 diffs (UI + Still Hook v2) and other LV patches
        overlap_v2 = v2_diff_indices.intersection(range(s, e))
        require(
            not overlap_v2,
            f"Overlap between LiveView Hook 0x{p['va']:08x} and full_v2 diffs: {sorted(overlap_v2)[:8]}",
        )
        overlap_lv = lv_seen.intersection(range(s, e))
        require(not overlap_lv, f"Self-overlap in LiveView Hook patches at 0x{p['va']:08x}")
        lv_seen.update(range(s, e))
        out_pay[s:e] = p["patched"]

    # Repack using x100_repack (valid Type-3 checksum)
    new_cksum = x100_repack.repack_dat(str(FULL_V2_DAT), bytes(out_pay), str(OUT_DAT))
    out_sha256 = hashlib.sha256(OUT_DAT.read_bytes()).hexdigest()

    # Generate x100_4filmsim_full_v3_camera.json from x100_stock_camera.json
    cam_cfg = json.loads(STOCK_CAM_JSON.read_text(encoding="utf-8"))
    cam_cfg["firmware_files"]["update"] = str(OUT_DAT)
    OUT_CAM_JSON.write_text(json.dumps(cam_cfg, indent=2) + "\n", encoding="utf-8")

    print(f"[OK] Built {OUT_DAT}")
    print(f"     Size               : {OUT_DAT.stat().st_size} bytes")
    print(f"     SHA-256            : {out_sha256}")
    print(f"     Type-3 Checksum    : 0x{new_cksum:08x}")
    print(f"     Inherited v2 diffs : {len(v2_diff_indices)} bytes (56 UI + Still ISP Hook v2)")
    print(f"     LiveView Hook v2   : {len(lv_patches)} patches ({sum(p['size'] for p in lv_patches)} bytes total)")
    print(f"[OK] Built {OUT_CAM_JSON}")


def verify() -> None:
    print("=== Running Offline Verification (--verify) ===")
    require(x100_repack.verify_dat(str(OUT_DAT)), "Type-3 checksum verification FAILED!")

    stock_pay = decode_dat_payload(STOCK_DAT)
    v2_full_pay = decode_dat_payload(FULL_V2_DAT)
    v3_full_pay = decode_dat_payload(OUT_DAT)
    lv_patches = parse_hook_toml(LV_HOOK_V2_TOML)
    require(len(lv_patches) == 3, f"Expected 3 LiveView Hook patches, got {len(lv_patches)}")

    v2_diff_set = set(find_diff_byte_indices(stock_pay, v2_full_pay))
    v3_diff_list = find_diff_byte_indices(stock_pay, v3_full_pay)
    v3_diff_set = set(v3_diff_list)

    # 1. Verify all 3 LiveView Hook v2 patches match byte-for-byte & disjoint from v2 diffs
    lv_allowed_set: set[int] = set()
    lv_actual_diff_bytes = 0
    for p in lv_patches:
        s, e = p["payload_off"], p["payload_off"] + p["size"]
        require(0 <= s < e <= len(v3_full_pay), f"Out-of-bounds patch 0x{p['va']:08x}")
        require(v3_full_pay[s:e] == p["patched"], f"Patched bytes mismatch at 0x{p['va']:08x}")
        require(stock_pay[s:e] == p["original"], f"Stock original_hex mismatch at 0x{p['va']:08x}")
        require(v2_full_pay[s:e] == p["original"], f"full_v2 original_hex mismatch at 0x{p['va']:08x}")
        require(not v2_diff_set.intersection(range(s, e)), f"Overlap with full_v2 at 0x{p['va']:08x}")
        lv_allowed_set.update(range(s, e))
        lv_actual_diff_bytes += sum(1 for i in range(s, e) if v3_full_pay[i] != stock_pay[i])

    # 2. Verify ZERO unauthorized diff bytes outside (full_v2 diffs ∪ 3 LiveView Hook v2 patches)
    unauthorized = v3_diff_set - (v2_diff_set | lv_allowed_set)
    require(
        not unauthorized,
        f"Found {len(unauthorized)} unauthorized diff bytes: {[hex(x) for x in sorted(unauthorized)[:10]]}",
    )

    # 3. Verify all full_v2 diffs (56 UI + Still Hook v2) survived 100% intact
    for idx in v2_diff_set:
        require(
            v3_full_pay[idx] == v2_full_pay[idx],
            f"Inherited v2 diff byte at 0x{idx:08x} was altered!",
        )

    # 4. Verify ROM 28-pt tone curve table & old v1 .data cave (0x00de6000) are 100% untouched
    rom_off = va_to_payload_off(ROM_TONE_CURVE_VA)
    require(
        v3_full_pay[rom_off : rom_off + ROM_TONE_CURVE_LEN] == stock_pay[rom_off : rom_off + ROM_TONE_CURVE_LEN],
        "ROM 28-pt tone curve table was modified!",
    )
    old_cave_off = va_to_payload_off(OLD_V1_DATA_CAVE_VA)
    require(
        v3_full_pay[old_cave_off : old_cave_off + OLD_V1_DATA_CAVE_LEN] == stock_pay[old_cave_off : old_cave_off + OLD_V1_DATA_CAVE_LEN],
        "Old v1 .data cave 0x00de6000 was modified!",
    )

    # 5. Verify camera JSON
    cam_cfg = json.loads(OUT_CAM_JSON.read_text(encoding="utf-8"))
    require(cam_cfg.get("body") == "x100", f"Unexpected body in camera JSON: {cam_cfg.get('body')}")
    require(cam_cfg.get("firmware") == "x100-211", f"Unexpected firmware in camera JSON: {cam_cfg.get('firmware')}")
    require(
        pathlib.Path(cam_cfg["firmware_files"]["update"]).resolve() == OUT_DAT.resolve(),
        "Camera JSON update path does not point to OUT_DAT",
    )
    require(OUT_DAT.exists(), f"Missing OUT_DAT: {OUT_DAT}")

    print("[PASS] Diff audit vs FPUPDATE.DAT:")
    print(f"       Total diff bytes         : {len(v3_diff_list)} bytes")
    print(f"       - Inherited full_v2 diffs: {len(v2_diff_set)} bytes (56 UI + Still ISP Hook v2)")
    print(f"       - LiveView Hook v2 diffs : {lv_actual_diff_bytes} bytes changed within {len(lv_allowed_set)} B (3 .text patches)")
    print("       - Unauthorized diffs     : 0 bytes")
    print("       - full_v2 / LV overlap   : 0 bytes")
    print(
        f"[PASS] ROM tone curve table (0x{ROM_TONE_CURVE_VA:08x}, {ROM_TONE_CURVE_LEN} B) "
        f"& old v1 cave (0x{OLD_V1_DATA_CAVE_VA:08x}) 100% untouched"
    )
    print(f"[PASS] Camera config valid      : {OUT_CAM_JSON} -> {cam_cfg['firmware_files']['update']}")
    print("\nALL OFFLINE VERIFICATION CHECKS PASSED.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build and verify X100 4-FilmSim Full v3 DAT")
    parser.add_argument("--verify", action="store_true", help="Run offline verification against FPUPDATE.DAT")
    args = parser.parse_args()
    if args.verify:
        verify()
    else:
        build()


if __name__ == "__main__":
    main()
