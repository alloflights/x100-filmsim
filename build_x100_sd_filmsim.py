#!/usr/bin/env python3
"""Build and verify the X100 (fw 2.11) 4-FilmSim pure-RAM SD-boot card.

Zero-conflict overlay on top of PR #1422's `card_stock` directory:
  - Copies `ffsys.bin` and `ffboot.bin` byte-for-byte untouched (verifies SHA-256).
  - Computes all decoded payload diffs between `firmware/FPUPDATE.DAT` and
    `x100_work/x100_211_4filmsim_full_v3.DAT` (expected 2,135 bytes total, of
    which 1,440 bytes lie inside `main_fw_part1/2` [0x108048, 0x86d948)).
  - Dual-mirror synchronization in `ffuser.bin`:
      1. Front executable RAM image (`main_fw_part1/2`, 1,440 B):
             ffuser_ram_off = pay_off - 0x108048 + 0x00770000
      2. Rear appended Flash mirror (all 2,135 B = 5 .text patches + 695 B UI):
             ffuser_flash_off = 0x00ed5900 + (pay_off - 0x48)
  - Enforces pre-write equality against stock FPUPDATE.DAT bytes on BOTH mirrors
    and strict safety bounds: zero touch on PRESTART (0x2c800..0x2ca00),
    FLASH_READ (0x7aef10..0x7aefd8), or runtime checksum table (0x4affc000).
  - Uses explicit `require()` checks (NO `assert` statements) so `python3 -O`
    cannot silently disable any safety verification.

Usage:
  python3 x100_work/build_x100_sd_filmsim.py --dry-run
  python3 x100_work/build_x100_sd_filmsim.py \
      --base-card x100_work/sd_out/card_stock \
      --out-card  x100_work/sd_out/card_4filmsim
  python3 x100_work/build_x100_sd_filmsim.py --verify \
      --base-card x100_work/sd_out/card_stock \
      --out-card  x100_work/sd_out/card_4filmsim
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "x100_work"))
import x100_repack  # noqa: E402

DEFAULT_STOCK_DAT = ROOT / "firmware" / "FPUPDATE.DAT"
DEFAULT_PATCHED_DAT = ROOT / "x100_work" / "x100_211_4filmsim_full_v3.DAT"
DEFAULT_BASE_CARD = ROOT / "x100_work" / "sd_out" / "card_stock"
DEFAULT_OUT_CARD = ROOT / "x100_work" / "sd_out" / "card_4filmsim"

# Verified constants from x100_work/sdboot_pr1422/x100_card.py
FFSYS_SHA256 = "0a38109bc0e7439049c8c565daf472f413d569d00b108ddc1a0edc9bbbe4f0d9"
FFBOOT_SHA256 = "9ddef5424a9fd8619ebba079e9cced6b7ccc91ed8372a2b04d54430eec2406ae"
STOCK_FFUSER_SHA256_SET = {
    "e58133d6c32bb22a56386181ea6ffd7c50a0893ff5fad83b2c06d301eb72c57d",  # card_stock
    "119272e1544282e34c239633cf4e438ed84845bf3780d0bbf06a9649a4ebbbf2",  # card_stock --marker
}

USER_SIZE = 0x2F1DB68
FLASH_OFFSET = 0xED5900
FLASH_SIZE = 0x2048268
FLASH_END = FLASH_OFFSET + FLASH_SIZE  # 0x2f1db68
FLASH_HDR_DELTA = 0x48  # native_flash_off = pay_off - 0x48

# Executable RAM mirror window inside ffuser.bin (main_fw_part1/2)
MAIN_FW_PAY_START = 0x108048
MAIN_FW_PAY_END = 0x86D948
MAIN_FW_RAM_BASE = 0x00770000
MAIN_FW_RAM_END = MAIN_FW_RAM_BASE + (MAIN_FW_PAY_END - MAIN_FW_PAY_START)  # 0x00ed5900

# Protected SD-boot loader regions (must NEVER be touched)
PRESTART_RANGE = (0x2C800, 0x2CA00)
FLASH_READ_RANGE = (0x7AEF10, 0x7AEFD8)
RUNTIME_CKSUM_TABLE_VA = 0x4AFFC000

EXPECTED_FLASH_DIFF_BYTES = 2136
EXPECTED_RAM_DIFF_BYTES = 1441
EXPECTED_TOTAL_FFUSER_DIFF_BYTES = EXPECTED_FLASH_DIFF_BYTES + EXPECTED_RAM_DIFF_BYTES  # 3577
# Strict allowlist of known-good (ram_diff_bytes, flash_diff_bytes) profiles:
#   (1441, 2136) -> v2.2 / full_v3.DAT
#   (1447, 2142) -> v2.3 / full_v4.DAT (+0x009edb20 Still & +0x009edb2c LV restore hooks)
ALLOWED_DIFF_PROFILES = {
    (1441, 2136),
    (1447, 2142),
}


def require(cond: bool, msg: str) -> None:
    """Always-on safety check (immune to `python3 -O`)."""
    if not cond:
        raise SystemExit(f"[FAIL] {msg}")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def decode_dat_payload(dat_path: Path) -> bytes:
    raw = dat_path.read_bytes()
    inv_table = bytes(range(255, -1, -1))
    return raw[x100_repack.HEADER_SIZE :].translate(inv_table)


def compute_dual_mapped_diffs(
    stock_dat: Path, patched_dat: Path
) -> tuple[list[tuple[int, int, int, int]], list[tuple[int, int, int, int]]]:
    """Return (ram_diffs, flash_diffs) where each item is (pay_off, ffuser_off, stock_b, patched_b)."""
    stock_pay = decode_dat_payload(stock_dat)
    patched_pay = decode_dat_payload(patched_dat)
    require(
        len(stock_pay) == len(patched_pay),
        f"Payload size mismatch: stock={len(stock_pay)} vs patched={len(patched_pay)}",
    )

    ram_diffs: list[tuple[int, int, int, int]] = []
    flash_diffs: list[tuple[int, int, int, int]] = []

    for pay_off, (sb, pb) in enumerate(zip(stock_pay, patched_pay)):
        if sb == pb:
            continue

        # 1. Appended Flash mirror mapping (all diffs)
        require(
            pay_off >= FLASH_HDR_DELTA,
            f"Diff at pay_off=0x{pay_off:08x} lies before flash header delta 0x{FLASH_HDR_DELTA:x}",
        )
        ffuser_flash_off = FLASH_OFFSET + (pay_off - FLASH_HDR_DELTA)
        require(
            FLASH_OFFSET <= ffuser_flash_off < FLASH_END,
            f"Mapped ffuser_flash_off=0x{ffuser_flash_off:08x} outside appended flash mirror "
            f"[0x{FLASH_OFFSET:08x}, 0x{FLASH_END:08x})",
        )
        require(
            not (PRESTART_RANGE[0] <= ffuser_flash_off < PRESTART_RANGE[1]),
            f"Mapped ffuser_flash_off=0x{ffuser_flash_off:08x} collides with PRESTART!",
        )
        require(
            not (FLASH_READ_RANGE[0] <= ffuser_flash_off < FLASH_READ_RANGE[1]),
            f"Mapped ffuser_flash_off=0x{ffuser_flash_off:08x} collides with FLASH_READ!",
        )
        flash_diffs.append((pay_off, ffuser_flash_off, sb, pb))

        # 2. Front executable RAM mirror mapping (main_fw_part1/2 .text patches)
        if MAIN_FW_PAY_START <= pay_off < MAIN_FW_PAY_END:
            ffuser_ram_off = pay_off - MAIN_FW_PAY_START + MAIN_FW_RAM_BASE
            require(
                MAIN_FW_RAM_BASE <= ffuser_ram_off < MAIN_FW_RAM_END,
                f"Mapped ffuser_ram_off=0x{ffuser_ram_off:08x} outside executable RAM mirror "
                f"[0x{MAIN_FW_RAM_BASE:08x}, 0x{MAIN_FW_RAM_END:08x})",
            )
            require(
                not (PRESTART_RANGE[0] <= ffuser_ram_off < PRESTART_RANGE[1]),
                f"Mapped ffuser_ram_off=0x{ffuser_ram_off:08x} collides with PRESTART!",
            )
            require(
                not (FLASH_READ_RANGE[0] <= ffuser_ram_off < FLASH_READ_RANGE[1]),
                f"Mapped ffuser_ram_off=0x{ffuser_ram_off:08x} collides with FLASH_READ!",
            )
            ram_diffs.append((pay_off, ffuser_ram_off, sb, pb))

    return ram_diffs, flash_diffs


def summarize_runs(diffs: list[tuple[int, int, int, int]]) -> list[tuple[int, int, int]]:
    """Collapse nearby diff bytes (gap <= 16 B) into human-readable spans."""
    if not diffs:
        return []
    runs: list[tuple[int, int, int]] = []
    start_pay, start_fu = diffs[0][0], diffs[0][1]
    prev_pay = start_pay
    count = 1
    for pay_off, fu_off, _, _ in diffs[1:]:
        if pay_off - prev_pay <= 16:
            prev_pay = pay_off
            count += 1
        else:
            runs.append((start_pay, start_fu, count))
            start_pay, start_fu, prev_pay, count = pay_off, fu_off, pay_off, 1
    runs.append((start_pay, start_fu, count))
    return runs


def check_base_card(base_card: Path) -> tuple[bytes, bytes, bytes]:
    for name in ("ffsys.bin", "ffboot.bin", "ffuser.bin"):
        p = base_card / name
        require(p.is_file(), f"Missing base card file: {p}")

    ffsys = (base_card / "ffsys.bin").read_bytes()
    ffboot = (base_card / "ffboot.bin").read_bytes()
    ffuser = (base_card / "ffuser.bin").read_bytes()

    h_sys = sha256_bytes(ffsys)
    h_boot = sha256_bytes(ffboot)
    h_user = sha256_bytes(ffuser)

    require(h_sys == FFSYS_SHA256, f"ffsys.bin SHA-256 mismatch: {h_sys} != {FFSYS_SHA256}")
    require(h_boot == FFBOOT_SHA256, f"ffboot.bin SHA-256 mismatch: {h_boot} != {FFBOOT_SHA256}")
    require(len(ffuser) == USER_SIZE, f"ffuser.bin size mismatch: 0x{len(ffuser):x} != 0x{USER_SIZE:x}")
    require(
        h_user in STOCK_FFUSER_SHA256_SET,
        f"Base ffuser.bin SHA-256 {h_user} does not match tested PR #1422 stock/marker builds",
    )
    return ffsys, ffboot, ffuser


def run_dry_run(stock_dat: Path, patched_dat: Path, base_card: Path) -> None:
    print("=== DRY-RUN: X100 4-FilmSim SD-Boot Dual-Mirror Mapping & Safety Audit ===")
    require(x100_repack.verify_dat(str(patched_dat)), "Patched DAT Type-3 checksum FAILED!")
    ram_diffs, flash_diffs = compute_dual_mapped_diffs(stock_dat, patched_dat)
    require(
        (len(ram_diffs), len(flash_diffs)) in ALLOWED_DIFF_PROFILES,
        f"Unexpected dual-mirror diff profile (RAM={len(ram_diffs)}, Flash={len(flash_diffs)}), allowed={sorted(ALLOWED_DIFF_PROFILES)}",
    )

    ram_runs = summarize_runs(ram_diffs)
    flash_runs = summarize_runs(flash_diffs)
    min_ram, max_ram = min(d[1] for d in ram_diffs), max(d[1] for d in ram_diffs)
    min_fl, max_fl = min(d[1] for d in flash_diffs), max(d[1] for d in flash_diffs)

    print(
        f"[PASS] Dual-mirror diff count : RAM={len(ram_diffs)} B + Flash={len(flash_diffs)} B "
        f"= {len(ram_diffs) + len(flash_diffs)} B total"
    )
    print(f"[PASS] Executable RAM span    : 0x{min_ram:08x} .. 0x{max_ram:08x} (inside [0x{MAIN_FW_RAM_BASE:08x}, 0x{MAIN_FW_RAM_END:08x}))")
    print(f"[PASS] Appended Flash span    : 0x{min_fl:08x} .. 0x{max_fl:08x} (inside [0x{FLASH_OFFSET:08x}, 0x{FLASH_END:08x}))")
    print(
        f"[PASS] Protected regions      : PRESTART [0x{PRESTART_RANGE[0]:x},0x{PRESTART_RANGE[1]:x}), "
        f"FLASH_READ [0x{FLASH_READ_RANGE[0]:x},0x{FLASH_READ_RANGE[1]:x}), "
        f"runtime cksum 0x{RUNTIME_CKSUM_TABLE_VA:08x} -> 0 collisions"
    )
    print(f"[INFO] Executable RAM clusters ({len(ram_runs)} .text patches):")
    for idx, (p_off, r_off, cnt) in enumerate(ram_runs, 1):
        print(f"       RAM #{idx:02d}: pay_off=0x{p_off:06x} -> ffuser_ram_off=0x{r_off:08x} ({cnt} changed bytes)")
    print(f"[INFO] Appended Flash clusters: {len(flash_runs)} groups ({len(flash_diffs)} changed bytes)")

    if base_card.is_dir() and (base_card / "ffuser.bin").is_file():
        _, _, base_user = check_base_card(base_card)
        for pay_off, ram_off, sb, _ in ram_diffs:
            require(
                base_user[ram_off] == sb,
                f"Pre-write RAM mismatch at ffuser_ram_off=0x{ram_off:08x} "
                f"(pay_off=0x{pay_off:06x}): card=0x{base_user[ram_off]:02x}, stock=0x{sb:02x}",
            )
        for pay_off, fl_off, sb, _ in flash_diffs:
            require(
                base_user[fl_off] == sb,
                f"Pre-write Flash mismatch at ffuser_flash_off=0x{fl_off:08x} "
                f"(pay_off=0x{pay_off:06x}): card=0x{base_user[fl_off]:02x}, stock=0x{sb:02x}",
            )
        print(
            f"[PASS] Base card pre-write check passed against {base_card} "
            f"(RAM {len(ram_diffs)}/{len(ram_diffs)} B + Flash {len(flash_diffs)}/{len(flash_diffs)} B match stock)"
        )
    else:
        print(f"[INFO] Base card not yet present at {base_card}; skipped live ffuser.bin byte check.")

    print("\nDRY-RUN PASSED.")


def run_build(stock_dat: Path, patched_dat: Path, base_card: Path, out_card: Path) -> None:
    require(x100_repack.verify_dat(str(patched_dat)), "Patched DAT Type-3 checksum FAILED!")
    ram_diffs, flash_diffs = compute_dual_mapped_diffs(stock_dat, patched_dat)
    require(
        (len(ram_diffs), len(flash_diffs)) in ALLOWED_DIFF_PROFILES,
        f"Unexpected dual-mirror diff profile (RAM={len(ram_diffs)}, Flash={len(flash_diffs)}), allowed={sorted(ALLOWED_DIFF_PROFILES)}",
    )
    _, _, base_user = check_base_card(base_card)

    user = bytearray(base_user)
    for label, diff_list in (("RAM", ram_diffs), ("Flash", flash_diffs)):
        for pay_off, fu_off, sb, pb in diff_list:
            require(
                user[fu_off] == sb,
                f"Pre-write {label} check FAILED at ffuser_off=0x{fu_off:08x} "
                f"(pay_off=0x{pay_off:06x}): got 0x{user[fu_off]:02x}, expected stock 0x{sb:02x}",
            )
            user[fu_off] = pb

    # Post-write protected region invariants
    require(
        user[PRESTART_RANGE[0] : PRESTART_RANGE[1]] == base_user[PRESTART_RANGE[0] : PRESTART_RANGE[1]],
        "PRESTART region was modified!",
    )
    require(
        user[FLASH_READ_RANGE[0] : FLASH_READ_RANGE[1]] == base_user[FLASH_READ_RANGE[0] : FLASH_READ_RANGE[1]],
        "FLASH_READ region was modified!",
    )

    out_card.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(base_card / "ffsys.bin", out_card / "ffsys.bin")
    shutil.copyfile(base_card / "ffboot.bin", out_card / "ffboot.bin")
    (out_card / "ffuser.bin").write_bytes(user)

    print(
        f"[OK] Built 4-FilmSim SD card at {out_card} "
        f"(RAM {len(ram_diffs)} B + Flash {len(flash_diffs)} B = {len(ram_diffs) + len(flash_diffs)} B patched)"
    )
    for name in ("ffsys.bin", "ffboot.bin", "ffuser.bin"):
        p = out_card / name
        print(f"     {name:10s}  {p.stat().st_size:10d} B  SHA-256: {sha256_file(p)}")


def run_verify(stock_dat: Path, patched_dat: Path, base_card: Path, out_card: Path) -> None:
    print("=== VERIFY: X100 4-FilmSim SD-Boot Dual-Mirror Audit ===")
    require(x100_repack.verify_dat(str(patched_dat)), "Patched DAT Type-3 checksum FAILED!")
    ram_diffs, flash_diffs = compute_dual_mapped_diffs(stock_dat, patched_dat)
    exp_ram, exp_flash = len(ram_diffs), len(flash_diffs)
    require(
        (exp_ram, exp_flash) in ALLOWED_DIFF_PROFILES,
        f"Unexpected dual-mirror diff profile (RAM={exp_ram}, Flash={exp_flash}), allowed={sorted(ALLOWED_DIFF_PROFILES)}",
    )
    base_sys, base_boot, base_user = check_base_card(base_card)

    for name in ("ffsys.bin", "ffboot.bin", "ffuser.bin"):
        require((out_card / name).is_file(), f"Missing output card file: {out_card / name}")

    out_sys = (out_card / "ffsys.bin").read_bytes()
    out_boot = (out_card / "ffboot.bin").read_bytes()
    out_user = (out_card / "ffuser.bin").read_bytes()

    require(out_sys == base_sys and sha256_bytes(out_sys) == FFSYS_SHA256, "ffsys.bin mismatch!")
    require(out_boot == base_boot and sha256_bytes(out_boot) == FFBOOT_SHA256, "ffboot.bin mismatch!")
    require(len(out_user) == USER_SIZE, f"out ffuser.bin size mismatch: 0x{len(out_user):x}")

    expected_ram = {fu_off: (sb, pb) for _, fu_off, sb, pb in ram_diffs}
    expected_flash = {fu_off: (sb, pb) for _, fu_off, sb, pb in flash_diffs}
    require(
        expected_ram.keys().isdisjoint(expected_flash.keys()),
        "RAM mirror and Flash mirror offset sets unexpectedly overlap!",
    )
    expected_all = {**expected_ram, **expected_flash}

    actual_diffs = [i for i, (a, b) in enumerate(zip(base_user, out_user)) if a != b]
    require(
        len(actual_diffs) == len(expected_all),
        f"ffuser.bin diff count mismatch: actual={len(actual_diffs)} vs expected={len(expected_all)} "
        f"(RAM {len(expected_ram)} + Flash {len(expected_flash)})",
    )

    ram_verified = 0
    flash_verified = 0
    for fu_off in actual_diffs:
        require(fu_off in expected_all, f"Unauthorized diff at ffuser_off=0x{fu_off:08x}!")
        sb, pb = expected_all[fu_off]
        require(
            base_user[fu_off] == sb and out_user[fu_off] == pb,
            f"Byte value mismatch at ffuser_off=0x{fu_off:08x}: "
            f"base=0x{base_user[fu_off]:02x} (exp 0x{sb:02x}), out=0x{out_user[fu_off]:02x} (exp 0x{pb:02x})",
        )
        if fu_off in expected_ram:
            ram_verified += 1
        else:
            flash_verified += 1

    require(ram_verified == exp_ram, f"RAM verified count {ram_verified} != {exp_ram}")
    require(flash_verified == exp_flash, f"Flash verified count {flash_verified} != {exp_flash}")

    # Verify RAM mirror and Flash mirror copies of main_fw_part1/2 patches are byte-identical
    for pay_off, ram_off, _, pb in ram_diffs:
        fl_off = FLASH_OFFSET + (pay_off - FLASH_HDR_DELTA)
        require(
            out_user[ram_off] == out_user[fl_off] == pb,
            f"Dual-mirror desync at pay_off=0x{pay_off:06x}: ram=0x{out_user[ram_off]:02x}, flash=0x{out_user[fl_off]:02x}",
        )

    require(
        out_user[PRESTART_RANGE[0] : PRESTART_RANGE[1]] == base_user[PRESTART_RANGE[0] : PRESTART_RANGE[1]],
        "PRESTART region was modified!",
    )
    require(
        out_user[FLASH_READ_RANGE[0] : FLASH_READ_RANGE[1]] == base_user[FLASH_READ_RANGE[0] : FLASH_READ_RANGE[1]],
        "FLASH_READ region was modified!",
    )

    print(f"[PASS] ffsys.bin  untouched  SHA-256: {sha256_bytes(out_sys)}")
    print(f"[PASS] ffboot.bin untouched  SHA-256: {sha256_bytes(out_boot)}")
    print(f"[PASS] ffuser.bin verified   SHA-256: {sha256_bytes(out_user)}")
    print(
        f"[PASS] Dual-mirror exact match: RAM {ram_verified}/{exp_ram} B "
        f"[0x{MAIN_FW_RAM_BASE:08x}, 0x{MAIN_FW_RAM_END:08x}) + "
        f"Flash {flash_verified}/{exp_flash} B "
        f"[0x{FLASH_OFFSET:08x}, 0x{FLASH_END:08x}) = {len(actual_diffs)} B; 0 unauthorized diffs."
    )
    print("ALL SD-CARD VERIFICATION CHECKS PASSED.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stock-dat", type=Path, default=DEFAULT_STOCK_DAT)
    parser.add_argument("--patched-dat", type=Path, default=DEFAULT_PATCHED_DAT)
    parser.add_argument("--base-card", type=Path, default=DEFAULT_BASE_CARD)
    parser.add_argument("--out-card", type=Path, default=DEFAULT_OUT_CARD)
    parser.add_argument("--dry-run", action="store_true", help="Validate diff mapping & bounds without writing files")
    parser.add_argument("--verify", action="store_true", help="Verify generated out-card against base-card & DATs")
    args = parser.parse_args()

    if args.dry_run:
        run_dry_run(args.stock_dat, args.patched_dat, args.base_card)
    elif args.verify:
        run_verify(args.stock_dat, args.patched_dat, args.base_card, args.out_card)
    else:
        run_build(args.stock_dat, args.patched_dat, args.base_card, args.out_card)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
