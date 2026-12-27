#!/usr/bin/env python3
"""
build_x100_4filmsim_full_v2.py

Merges:
  - Trilingual (EN/ZH-CN/JA) UI strings from `x100_work/x100_211_4filmsim_v2.DAT`
  - Safe ARM32 ISP Hook v2 (.text executable cave) from `x100_work/x100_4filmsim_isp_hook_v2.toml`
into a single verified Type-3 firmware package:
  - `x100_work/x100_211_4filmsim_full_v2.DAT`
  - `x100_work/x100_4filmsim_full_v2_camera.json`

Usage:
  python3 x100_work/build_x100_4filmsim_full_v2.py           # build DAT + camera.json
  python3 x100_work/build_x100_4filmsim_full_v2.py --verify  # full offline verification vs FPUPDATE.DAT

NOTE: Offline emulator / PR #1422 dry-run tooling only. Does NOT flash any camera hardware.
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
V2_UI_DAT = ROOT / "x100_work" / "x100_211_4filmsim_v2.DAT"
HOOK_V2_TOML = ROOT / "x100_work" / "x100_4filmsim_isp_hook_v2.toml"
STOCK_CAM_JSON = ROOT / "x100_work" / "x100_stock_camera.json"

OUT_DAT = ROOT / "x100_work" / "x100_211_4filmsim_full_v2.DAT"
OUT_CAM_JSON = ROOT / "x100_work" / "x100_4filmsim_full_v2_camera.json"

BASE_VA = 0x00770000
BASE_OFF = 0x00108048
FLASH_HDR_DELTA = 0x48  # payload_off - native_flash_off

# Reference stock regions that MUST remain 100% untouched
ROM_TONE_CURVE_VA = 0x00912B84
ROM_TONE_CURVE_LEN = 0x1000
OLD_V1_DATA_CAVE_VA = 0x00DE6000
OLD_V1_DATA_CAVE_LEN = 768


def va_to_payload_off(va: int) -> int:
    return va - BASE_VA + BASE_OFF


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"[FAIL] {msg}")


def payload_off_to_va(off: int) -> int:
    return off - BASE_OFF + BASE_VA


def decode_dat_payload(dat_path: pathlib.Path) -> bytes:
    raw = dat_path.read_bytes()
    return bytes(b ^ 0xFF for b in raw[x100_repack.HEADER_SIZE :])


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
        require(len(orig) == len(pat), f"Patch length mismatch at 0x{va:08x}: {len(orig)} vs {len(pat)}")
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


def group_diff_spans(indices: list[int], max_gap: int = 32) -> list[tuple[int, int]]:
    """Groups nearby differing byte offsets into logical string/patch spans."""
    if not indices:
        return []
    spans = []
    start = prev = indices[0]
    for idx in indices[1:]:
        if idx - prev <= max_gap:
            prev = idx
        else:
            spans.append((start, prev + 1))
            start = prev = idx
    spans.append((start, prev + 1))
    return spans


def print_pr1422_table(patches: list[dict], ui_spans: list[tuple[int, int]]) -> None:
    print("\n=== PR #1422 (`ffuser.bin` Pure-RAM SD Boot) Offline Offset Mapping ===")
    print("  Formula: payload_off = va - 0x00770000 + 0x00108048 | native_flash_off = payload_off - 0x48")
    print(f"  {'Item':<26} {'VA':<12} {'payload_off':<12} {'flash_off':<12} {'PR#1422 RAM(0x4b000000+pay)':<28} {'Size':>6}")
    for i, p in enumerate(patches, 1):
        ram_mirror = 0x4B000000 + p["payload_off"]
        print(
            f"  {'ISP Hook v2 #' + str(i):<26} "
            f"0x{p['va']:08x}   0x{p['payload_off']:08x}   0x{p['native_flash_off']:08x}   "
            f"0x{ram_mirror:08x}                   {p['size']:>4} B"
        )
    if ui_spans:
        ui_min = ui_spans[0][0]
        ui_max = ui_spans[-1][1]
        ui_va_min = payload_off_to_va(ui_min)
        ui_va_max = payload_off_to_va(ui_max - 1)
        print(
            f"  {'UI Strings (' + str(len(ui_spans)) + ' spans)':<26} "
            f"0x{ui_va_min:08x}.. 0x{ui_min:08x}.. 0x{ui_min-FLASH_HDR_DELTA:08x}.. "
            f"0x{0x4B000000+ui_min:08x}..0x{0x4B000000+ui_max:08x}   {ui_max-ui_min:>6} B span"
        )
        print(f"    (UI VA range: 0x{ui_va_min:08x}..0x{ui_va_max:08x}, flash_off: 0x{ui_min-FLASH_HDR_DELTA:08x}..0x{ui_max-1-FLASH_HDR_DELTA:08x})")


def build() -> None:
    stock_pay = decode_dat_payload(STOCK_DAT)
    v2_pay = decode_dat_payload(V2_UI_DAT)
    patches = parse_hook_toml(HOOK_V2_TOML)
    require(len(patches) == 2, f"Expected 2 ISP Hook v2 patches, got {len(patches)}")

    # Identify all UI diff byte offsets already present in v2.DAT
    ui_diff_indices = set(find_diff_byte_indices(stock_pay, v2_pay))
    ui_spans = group_diff_spans(sorted(ui_diff_indices), max_gap=32)

    out_pay = bytearray(v2_pay)
    for p in patches:
        s, e = p["payload_off"], p["payload_off"] + p["size"]
        require(0 <= s < e <= len(out_pay), f"Patch 0x{p['va']:08x} out of bounds!")
        # 1. Enforce 100% original_hex match
        actual = bytes(out_pay[s:e])
        require(
            actual == p["original"],
            f"original_hex mismatch at VA 0x{p['va']:08x} (payload_off 0x{s:08x})!",
        )
        # 2. Enforce zero overlap with any UI string diff bytes
        overlap = ui_diff_indices.intersection(range(s, e))
        require(not overlap, f"Overlap detected between ISP Hook 0x{p['va']:08x} and UI diffs: {sorted(overlap)[:8]}")
        out_pay[s:e] = p["patched"]

    # Repack using x100_repack (valid Type-3 checksum)
    new_cksum = x100_repack.repack_dat(str(V2_UI_DAT), bytes(out_pay), str(OUT_DAT))
    out_sha256 = hashlib.sha256(OUT_DAT.read_bytes()).hexdigest()

    # Generate x100_4filmsim_full_v2_camera.json from x100_stock_camera.json
    cam_cfg = json.loads(STOCK_CAM_JSON.read_text(encoding="utf-8"))
    cam_cfg["firmware_files"]["update"] = str(OUT_DAT)
    OUT_CAM_JSON.write_text(json.dumps(cam_cfg, indent=2) + "\n", encoding="utf-8")

    print(f"[OK] Built {OUT_DAT}")
    print(f"     Size            : {OUT_DAT.stat().st_size} bytes")
    print(f"     SHA-256         : {out_sha256}")
    print(f"     Type-3 Checksum : 0x{new_cksum:08x}")
    print(f"     UI diff bytes   : {len(ui_diff_indices)} bytes across {len(ui_spans)} spans")
    print(f"     ISP Hook patches: {len(patches)} patches ({sum(p['size'] for p in patches)} bytes total)")
    print(f"[OK] Built {OUT_CAM_JSON}")
    print_pr1422_table(patches, ui_spans)


def verify() -> None:
    print("=== Running Offline Verification (--verify) ===")
    # 1. Verify Type-3 checksum
    require(bool(x100_repack.verify_dat(str(OUT_DAT))), "Type-3 checksum verification FAILED!")

    stock_pay = decode_dat_payload(STOCK_DAT)
    v2_pay = decode_dat_payload(V2_UI_DAT)
    full_pay = decode_dat_payload(OUT_DAT)
    patches = parse_hook_toml(HOOK_V2_TOML)

    ui_diff_set = set(find_diff_byte_indices(stock_pay, v2_pay))
    full_diff_list = find_diff_byte_indices(stock_pay, full_pay)
    full_diff_set = set(full_diff_list)

    # 2. Verify all 2 ISP Hook patches are present byte-for-byte and disjoint from UI diffs
    hook_allowed_set: set[int] = set()
    hook_actual_diff_bytes = 0
    for p in patches:
        s, e = p["payload_off"], p["payload_off"] + p["size"]
        require(0 <= s < e <= len(full_pay), f"Out-of-bounds patch 0x{p['va']:08x}")
        require(full_pay[s:e] == p["patched"], f"Patched bytes mismatch at 0x{p['va']:08x}")
        require(stock_pay[s:e] == p["original"], f"Stock original_hex mismatch at 0x{p['va']:08x}")
        require(not ui_diff_set.intersection(range(s, e)), f"UI/Hook overlap at 0x{p['va']:08x}")
        hook_allowed_set.update(range(s, e))
        hook_actual_diff_bytes += sum(1 for i in range(s, e) if full_pay[i] != stock_pay[i])

    # 3. Verify ZERO unauthorized diff bytes outside (UI diffs ∪ 2 ISP Hook patches)
    unauthorized = full_diff_set - (ui_diff_set | hook_allowed_set)
    require(not unauthorized, f"Found {len(unauthorized)} unauthorized diff bytes: {[hex(x) for x in sorted(unauthorized)[:10]]}")
    # Also verify all UI diffs from v2.DAT survived 100% intact
    for idx in ui_diff_set:
        require(full_pay[idx] == v2_pay[idx], f"UI diff byte at 0x{idx:08x} was altered!")

    # 4. Verify ROM 28-pt tone curve table & old v1 .data cave (0x00de6000) are 100% untouched
    rom_off = va_to_payload_off(ROM_TONE_CURVE_VA)
    require(
        full_pay[rom_off : rom_off + ROM_TONE_CURVE_LEN] == stock_pay[rom_off : rom_off + ROM_TONE_CURVE_LEN],
        "ROM 28-pt tone curve table was modified!",
    )
    old_cave_off = va_to_payload_off(OLD_V1_DATA_CAVE_VA)
    require(
        full_pay[old_cave_off : old_cave_off + OLD_V1_DATA_CAVE_LEN] == stock_pay[old_cave_off : old_cave_off + OLD_V1_DATA_CAVE_LEN],
        "Old v1 .data cave 0x00de6000 was modified!",
    )

    # 5. Verify camera JSON
    cam_cfg = json.loads(OUT_CAM_JSON.read_text(encoding="utf-8"))
    require(cam_cfg.get("body") == "x100", f"Unexpected body: {cam_cfg.get('body')}")
    require(cam_cfg.get("firmware") == "x100-211", f"Unexpected firmware: {cam_cfg.get('firmware')}")
    require(
        pathlib.Path(cam_cfg["firmware_files"]["update"]).resolve() == OUT_DAT.resolve(),
        f"Camera config update path mismatch: {cam_cfg['firmware_files']['update']}",
    )
    require(OUT_DAT.exists(), f"Output DAT missing: {OUT_DAT}")

    ui_spans = group_diff_spans(sorted(ui_diff_set), max_gap=32)
    print(f"[PASS] Diff audit vs FPUPDATE.DAT:")
    print(f"       Total diff bytes      : {len(full_diff_list)} bytes")
    print(f"       - UI string diffs     : {len(ui_diff_set)} bytes ({len(ui_spans)} contiguous spans)")
    print(f"       - ISP Hook v2 diffs   : {hook_actual_diff_bytes} bytes changed within {len(hook_allowed_set)} B (2 .text patches)")
    print(f"       - Unauthorized diffs  : 0 bytes")
    print(f"       - UI / Hook overlap   : 0 bytes")
    print(f"[PASS] ROM tone curve table (0x{ROM_TONE_CURVE_VA:08x}, {ROM_TONE_CURVE_LEN} B) & old v1 cave (0x{OLD_V1_DATA_CAVE_VA:08x}) 100% untouched")
    print(f"[PASS] Camera config valid   : {OUT_CAM_JSON} -> {cam_cfg['firmware_files']['update']}")
    print_pr1422_table(patches, ui_spans)
    print("\nALL OFFLINE VERIFICATION CHECKS PASSED.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Build and verify X100 4-FilmSim Full v2 DAT")
    parser.add_argument("--verify", action="store_true", help="Run offline verification against FPUPDATE.DAT")
    args = parser.parse_args()
    if args.verify:
        verify()
    else:
        build()


if __name__ == "__main__":
    main()
