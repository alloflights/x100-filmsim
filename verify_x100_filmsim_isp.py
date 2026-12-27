#!/usr/bin/env python3
"""
X100 Film Simulation ISP Register Verifier & 5-Up Color Rendering Comparison Tool.

Features:
1. Verify `x100_4filmsim_isp_hook_v2.toml` (.text code cave `0x00a59804`, LUT base
   `0x00a59904`, 30 safe EXR Pro words per slot strictly capped at `0xfff30644`)
   word-for-word against `x100_custom_filmsims.json`.
2. Extract and verify Still ISP (`exr2-isp-still-processor`, `0xfff30300..0xfff30644`)
   and Live View ISP (`isp_fff21000_stub`, `0xfff21118..0xfff21260`, 30 words) registers
   from `fujimod-emulator` `board-state.json` or `FJMPAGE2` / CBOR snapshot files.
   Returns non-zero exit code (1) on any missing file, emulator failure, unmodeled MMIO,
   TOML/JSON drift, or register mismatch.
3. Generate a standard 2496x853 ColorChecker 24-patch + skin/sky/foliage/grayscale test
   chart (`x100_work/x100_test_scene.png`).
4. Apply the exact `emulator-imaging/src/film.rs` integer Film pipeline (3x3 color matrix,
   Bezier tone curve, chroma matrix, toning vector, luma chroma bands) to render a 5-up
   side-by-side comparison (`x100_work/x100_filmsim_5up_compare.png`) from either JSON
   design presets or `--render-from-liveview` captured Live View registers.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image, ImageDraw, ImageFont

WORK_DIR = Path(__file__).resolve().parent
DEFAULT_JSON = WORK_DIR / "x100_custom_filmsims.json"
DEFAULT_TOML = WORK_DIR / "x100_4filmsim_isp_hook_v2.toml"
DEFAULT_SCENE = WORK_DIR / "x100_test_scene.png"
DEFAULT_COMPARE = WORK_DIR / "x100_filmsim_5up_compare.png"

STILL_BASE = 0xFFF30000
LIVEVIEW_BASE = 0xFFF21000
HOOK_CAVE_VA = 0x00A59804
HOOK_LUT_BASE_VA = 0x00A59904  # 4 * 128 B = 512 B (0x00a59904..0x00a59b03)
FJMPAGE2_MAGIC = b"FJMPAGE2"
PAGE_BYTES = 4096

# Still ISP Hook v2/v3 safe 30-word layout (strictly capped at 0xfff30644; 2 trailing pad words in 32-word slot)
HOOK_REG_LAYOUT = [
    ("0x304_gain", 0x304, 1),       # 0xfff30304 (1w)
    ("0x400_matrix", 0x400, 6),     # 0xfff30400..0x414 (6w)
    ("0x500_tone", 0x500, 16),      # 0xfff30500..0x53c (16w)
    ("0x604_chroma", 0x604, 2),     # 0xfff30604..0x608 (2w)
    ("0x628_tone_tint", 0x628, 2),  # 0xfff30628..0x62c (2w)
    ("0x63c_tone_fade", 0x63C, 1),  # 0xfff3063c (1w)
    ("0x640_bands", 0x640, 2),      # 0xfff30640..0x644 (2w, strictly <= 0xfff30644)
]

# Live View ISP (0xfff21000 register-stub) 30-word film-sim layout:
# (json_group_name, lv_offset, still_offset, word_count)
LIVEVIEW_REG_LAYOUT = [
    ("0x400_matrix", 0x118, 0x400, 6),
    ("0x500_tone", 0x15C, 0x500, 16),
    ("0x604_chroma", 0x210, 0x604, 2),
    ("0x640_bands", 0x24C, 0x640, 6),
]

ALL_FILM_GROUPS = [
    ("0x304_gain", 0x304, 11),
    ("0x400_matrix", 0x400, 6),
    ("0x500_tone", 0x500, 16),
    ("0x604_chroma", 0x604, 2),
    ("0x628_tone_tint", 0x628, 2),
    ("0x63c_tone_fade", 0x63C, 1),
    ("0x640_bands", 0x640, 6),
]

# Still Hook v2/v3 LUT table order at 0x00a59904 + idx * 0x80 (slot 6..9 -> idx 0..3)
HOOK_INDEX_TO_PROFILE = {
    0: ("ACROS", 6),
    1: ("CLASSIC_NEG", 7),
    2: ("ETERNA", 8),
    3: ("CLASSIC_CHROME", 9),
}
HOOKED_PROFILE_NAMES = {name for name, _slot in HOOK_INDEX_TO_PROFILE.values()}

EXR_PRO_DIFFERENCES = [
    "0x300 gain: 原厂 X100 EXR Pro 表 (@0x009149a4) 仅 3 字 (0xfff30300..0x308)，"
    "v2/v3 仅安全写入 0xfff30304 (1 字，0x304_gain[0])。",
    "0x500 tone: 原厂 X100 EXR Pro 表 (@0x0090ea68) 为 31 字 (0xfff30500..0x578)，"
    "v2/v3 仅写前 16 字 (0xfff30500..0x53c)，保留后段二级寄存器不动。",
    "0x600 chroma/bands: 原厂 X100 EXR Pro 表 (@0x0091461c) 严格截止于 0xfff30644 (18 字)，"
    "v2/v3 在 0xfff30644 精确封顶（仅写 0x640_bands[0..1] 共 2 字，彻底消除 0xfff30648..0xfff30654 越界写）。",
]


# ---------------------------------------------------------------------------
# 1. Parsing TOML hook v2/v3, board-state.json, and FJMPAGE2 / CBOR snapshots
# ---------------------------------------------------------------------------


def parse_hook_pack_tables(toml_path: Path) -> dict[str, dict[int, int]]:
    """Parse the 4 film-sim 30-word safe LUT tables at 0x00a59904..0x00a59b03 from Still Hook v2/v3 TOML."""
    text = toml_path.read_text(encoding="utf-8")
    blocks = re.split(r"\[\[patch\]\]", text)[1:]
    mem_regions: list[tuple[int, bytes]] = []
    for blk in blocks:
        m_addr = re.search(r"address\s*=\s*(0x[0-9a-fA-F]+|\d+)", blk)
        m_hex = re.search(r'(?:patched_hex|hex_bytes)\s*=\s*"([^"]+)"', blk)
        if m_addr and m_hex:
            addr = int(m_addr.group(1), 0)
            raw = bytes.fromhex(re.sub(r"\s+", "", m_hex.group(1)))
            mem_regions.append((addr, raw))

    profiles: dict[str, dict[int, int]] = {}
    for idx, (prof_name, _slot) in HOOK_INDEX_TO_PROFILE.items():
        base_va = HOOK_LUT_BASE_VA + idx * 0x80
        blob = bytearray(0x80)
        covered = 0
        for addr, raw in mem_regions:
            r_end = addr + len(raw)
            ov_start = max(base_va, addr)
            ov_end = min(base_va + 0x80, r_end)
            if ov_start < ov_end:
                blob[ov_start - base_va : ov_end - base_va] = raw[
                    ov_start - addr : ov_end - addr
                ]
                covered += ov_end - ov_start
        if covered < 0x80:
            continue
        words = struct.unpack("<32I", blob)
        regs: dict[int, int] = {}
        w_idx = 0
        for _gname, reg_off, count in HOOK_REG_LAYOUT:
            for i in range(count):
                regs[STILL_BASE + reg_off + 4 * i] = words[w_idx]
                w_idx += 1
        profiles[prof_name] = regs
    return profiles


def load_custom_filmsims(json_path: Path) -> dict[str, dict[int, int]]:
    """Load register maps keyed by physical address (0xfff30xxx) from x100_custom_filmsims.json."""
    data = json.loads(json_path.read_text(encoding="utf-8"))
    out: dict[str, dict[int, int]] = {}
    for name, entry in data.items():
        regs: dict[int, int] = {}
        for gname, reg_off, count in ALL_FILM_GROUPS:
            vals = entry.get(gname, [])
            for i in range(min(count, len(vals))):
                regs[STILL_BASE + reg_off + 4 * i] = int(vals[i]) & 0xFFFFFFFF
        out[name] = regs
    return out


def decode_fjmpage2(blob: bytes) -> dict[str, Any]:
    """Decode a standalone FJMPAGE2 sparse page image (fujimod checkpoint.rs format)."""
    if len(blob) < 32 or blob[:8] != FJMPAGE2_MAGIC:
        raise ValueError("Not a valid FJMPAGE2 blob")
    total_len, count, blank = struct.unpack_from("<QQQ", blob, 8)
    pages: dict[int, bytes] = {}
    cursor = 32
    for _ in range(count):
        if cursor + 8 > len(blob):
            raise ValueError("Truncated FJMPAGE2 page index")
        pidx = struct.unpack_from("<Q", blob, cursor)[0]
        cursor += 8
        psize = min(PAGE_BYTES, total_len - pidx * PAGE_BYTES)
        if cursor + psize > len(blob):
            raise ValueError("Truncated FJMPAGE2 page payload")
        pages[pidx] = blob[cursor : cursor + psize]
        cursor += psize
    return {"total_len": total_len, "count": count, "blank": blank, "pages": pages}


def fjmpage2_read_u32(img: dict[str, Any], addr: int) -> int | None:
    """Read a little-endian u32 at physical/guest byte offset `addr` from decoded FJMPAGE2."""
    if addr < 0 or addr + 4 > img["total_len"]:
        return None
    pidx = addr // PAGE_BYTES
    poff = addr % PAGE_BYTES
    if poff + 4 <= PAGE_BYTES:
        page = img["pages"].get(pidx)
        if page is None:
            b = bytes([img["blank"]]) * 4
        else:
            b = page[poff : poff + 4]
        return struct.unpack("<I", b)[0]
    return None


def extract_board_state(path: Path) -> dict[str, Any]:
    """
    Extract ISP register banks from either:
    - `board-state.json` (JSON output from fujimod-emulator)
    - `FJMPAGE2` raw page dump (reads guest RAM film-sim vars 0x00ffe5cc / 0x00ffe5ec)
    - CBOR snapshot (`.bin` containing embedded `FJMPAGE2` blobs)
    """
    raw = path.read_bytes()

    # Case 1: standalone FJMPAGE2
    if raw[:8] == FJMPAGE2_MAGIC:
        img = decode_fjmpage2(raw)
        return {
            "source_type": "fjmpage2",
            "path": str(path),
            "still_regs": {},
            "still_nonzero_all": [],
            "param_nonzero": [],
            "live_isp_fff21000": {},
            "live_film_regs": {},
            "guest_ram_0x00ffe5cc": fjmpage2_read_u32(img, 0x00FFE5CC),
            "guest_ram_0x00ffe5ec": fjmpage2_read_u32(img, 0x00FFE5EC),
            "fjmpage2_meta": {
                "total_len": img["total_len"],
                "stored_pages": img["count"],
                "blank": img["blank"],
            },
        }

    # Case 2: CBOR snapshot containing embedded FJMPAGE2 blobs (e.g. snap.bin)
    if raw[:1] != b"{" and FJMPAGE2_MAGIC in raw:
        idx = raw.find(FJMPAGE2_MAGIC)
        total_len, count, blank = struct.unpack_from("<QQQ", raw, idx + 8)
        cursor = idx + 32
        pages: dict[int, bytes] = {}
        for _ in range(count):
            pidx = struct.unpack_from("<Q", raw, cursor)[0]
            cursor += 8
            psize = min(PAGE_BYTES, total_len - pidx * PAGE_BYTES)
            pages[pidx] = raw[cursor : cursor + psize]
            cursor += psize
        img = {"total_len": total_len, "count": count, "blank": blank, "pages": pages}
        return {
            "source_type": "cbor_snapshot_fjmpage2",
            "path": str(path),
            "still_regs": {},
            "still_nonzero_all": [],
            "param_nonzero": [],
            "live_isp_fff21000": {},
            "live_film_regs": {},
            "guest_ram_0x00ffe5cc": fjmpage2_read_u32(img, 0x00FFE5CC),
            "guest_ram_0x00ffe5ec": fjmpage2_read_u32(img, 0x00FFE5EC),
            "fjmpage2_meta": {
                "offset": idx,
                "total_len": total_len,
                "stored_pages": count,
                "blank": blank,
            },
        }

    # Case 3: board-state.json
    data = json.loads(raw.decode("utf-8"))
    bus = data.get("bus", {})
    devices = bus.get("devices", [])
    still_regs: dict[int, int] = {}
    still_nonzero_all: list[tuple[int, int]] = []
    param_nonzero: list[tuple[int, int]] = []
    live_isp_fff21000: dict[int, int] = {}

    for dev in devices:
        kind = dev.get("kind", "")
        if kind == "exr2-isp-still-processor":
            state = dev.get("state")
            if isinstance(state, list) and state and isinstance(state[0], list):
                r = state[0]
                for i, v in enumerate(r):
                    if v != 0:
                        still_nonzero_all.append((STILL_BASE + i * 4, int(v) & 0xFFFFFFFF))
                for off in range(0x300, 0x648, 4):
                    widx = off // 4
                    if widx < len(r):
                        still_regs[STILL_BASE + off] = int(r[widx]) & 0xFFFFFFFF
        elif kind == "exr2-isp-parameters":
            words = dev.get("state", {}).get("words", [])
            for i, v in enumerate(words):
                if v != 0:
                    param_nonzero.append((0xFFF19000 + i * 4, int(v) & 0xFFFFFFFF))
        elif kind == "register-stub" or dev.get("name") == "isp_fff21000_stub":
            wins = dev.get("windows", [])
            is_lv = dev.get("name") == "isp_fff21000_stub" or any(
                isinstance(w, dict) and w.get("base") == LIVEVIEW_BASE for w in wins
            )
            if is_lv:
                st = dev.get("state", {})
                wdict = st.get("state", {}).get("words") if isinstance(st.get("state"), dict) else None
                if wdict is None:
                    wdict = st.get("words", {})
                for k, v in (wdict or {}).items():
                    live_isp_fff21000[LIVEVIEW_BASE + int(k)] = int(v) & 0xFFFFFFFF

    return {
        "source_type": "board-state.json",
        "path": str(path),
        "instructions": data.get("instructions"),
        "failure": data.get("failure"),
        "unmodeled_count": len(bus.get("unmodeled", [])),
        "still_regs": still_regs,
        "still_nonzero_all": still_nonzero_all,
        "param_nonzero": param_nonzero,
        "live_isp_fff21000": live_isp_fff21000,
        "live_film_regs": extract_liveview_film_regs(live_isp_fff21000),
    }


def compare_registers(
    actual: dict[int, int],
    expected_json: dict[int, int],
    expected_toml: dict[int, int] | None,
    profile_name: str,
) -> dict[str, Any]:
    """Compare actual captured Still v2/v3 30-word safe range (0xfff30304..0xfff30644) against JSON & TOML."""
    hook_addrs: list[int] = []
    for _gname, reg_off, count in HOOK_REG_LAYOUT:
        for i in range(count):
            hook_addrs.append(STILL_BASE + reg_off + 4 * i)

    json_matches = 0
    toml_matches = 0
    nonzero_actual = 0
    mismatches: list[dict[str, Any]] = []
    json_vs_toml_diffs: list[tuple[int, int, int]] = []

    for addr in hook_addrs:
        a = actual.get(addr, 0)
        j = expected_json.get(addr, 0)
        t = expected_toml.get(addr, 0) if expected_toml is not None else None
        if a != 0:
            nonzero_actual += 1
        if a == j:
            json_matches += 1
        if t is not None:
            if a == t:
                toml_matches += 1
            if j != t:
                json_vs_toml_diffs.append((addr, j, t))
        if a != j or (t is not None and a != t):
            mismatches.append({"addr": f"0x{addr:08x}", "actual": a, "json": j, "toml": t})

    return {
        "profile": profile_name,
        "total_hook_words": len(hook_addrs),
        "nonzero_actual_words": nonzero_actual,
        "json_exact_matches": json_matches,
        "toml_exact_matches": toml_matches if expected_toml is not None else None,
        "json_vs_toml_diffs": json_vs_toml_diffs,
        "hook_triggered": nonzero_actual > 0 and (
            toml_matches == len(hook_addrs) if expected_toml is not None else json_matches == len(hook_addrs)
        ),
        "mismatches": mismatches,
    }


def extract_liveview_film_regs(live_isp: dict[int, int]) -> dict[int, int]:
    """Extract the 30 Live View film-sim words (0xfff21118..0xfff21260) from isp_fff21000_stub."""
    out: dict[int, int] = {}
    for _gname, lv_off, _still_off, count in LIVEVIEW_REG_LAYOUT:
        for i in range(count):
            addr = LIVEVIEW_BASE + lv_off + 4 * i
            if addr in live_isp:
                out[addr] = live_isp[addr]
    return out


def liveview_regs_to_film_regs(live_isp: dict[int, int]) -> dict[int, int]:
    """Map Live View ISP words (0xfff21118..0xfff21260) into FilmProcessor 0xfff30xxx register space."""
    mapped: dict[int, int] = {}
    for _gname, lv_off, still_off, count in LIVEVIEW_REG_LAYOUT:
        for i in range(count):
            lv_addr = LIVEVIEW_BASE + lv_off + 4 * i
            mapped[STILL_BASE + still_off + 4 * i] = int(live_isp.get(lv_addr, 0)) & 0xFFFFFFFF
    return mapped


def compare_liveview_registers(
    live_isp: dict[int, int],
    expected_json: dict[int, int],
    profile_name: str,
) -> dict[str, Any]:
    """Compare captured Live View 0xfff21118..0xfff21260 (30 words) word-for-word against JSON."""
    total_words = 0
    present_words = 0
    nonzero_words = 0
    exact_matches = 0
    group_summary: dict[str, dict[str, int]] = {}
    mismatches: list[dict[str, Any]] = []

    for gname, lv_off, still_off, count in LIVEVIEW_REG_LAYOUT:
        g_match = 0
        g_nonzero = 0
        for i in range(count):
            total_words += 1
            lv_addr = LIVEVIEW_BASE + lv_off + 4 * i
            still_addr = STILL_BASE + still_off + 4 * i
            present = lv_addr in live_isp
            actual = int(live_isp.get(lv_addr, 0)) & 0xFFFFFFFF
            expected = int(expected_json.get(still_addr, 0)) & 0xFFFFFFFF
            if present:
                present_words += 1
            if actual != 0:
                nonzero_words += 1
                g_nonzero += 1
            if present and actual == expected:
                exact_matches += 1
                g_match += 1
            else:
                mismatches.append(
                    {
                        "group": gname,
                        "lv_addr": f"0x{lv_addr:08x}",
                        "still_addr": f"0x{still_addr:08x}",
                        "present": present,
                        "actual": f"0x{actual:08x}",
                        "expected": f"0x{expected:08x}",
                    }
                )
        group_summary[gname] = {"matched": g_match, "total": count, "nonzero": g_nonzero}

    return {
        "profile": profile_name,
        "total_lv_words": total_words,
        "present_words": present_words,
        "nonzero_words": nonzero_words,
        "json_exact_matches": exact_matches,
        "all_matched": present_words == total_words and exact_matches == total_words,
        "groups": group_summary,
        "mismatches": mismatches,
    }


# ---------------------------------------------------------------------------
# 2. Exact `emulator-imaging/src/film.rs` Integer Film Pipeline (NumPy)
# ---------------------------------------------------------------------------


def _signed(v: int, bits: int) -> int:
    mask = (1 << bits) - 1
    v &= mask
    if v & (1 << (bits - 1)):
        v -= 1 << bits
    return v


def _build_bezier_lut(points: list[int], widths: list[int], size: int = 4096) -> np.ndarray:
    lut = np.zeros(size, dtype=np.int32)
    start = 0
    for k, width in enumerate(widths):
        end = min(size, start + width)
        if start >= size:
            break
        xs = np.arange(start, end, dtype=np.int64)
        t = ((xs - start) << 9) // width
        u = 512 - t
        p0, p1, p2, p3 = points[3 * k : 3 * k + 4]
        val = (
            u * u * u * p0
            + 3 * u * u * t * p1
            + 3 * u * t * t * p2
            + t * t * t * p3
            + (1 << 26)
        ) >> 27
        lut[start:end] = val.astype(np.int32)
        start += width
    if start < size:
        lut[start:size] = int(points[-1])
    return lut


class FilmProcessor:
    """Bit-accurate Python/NumPy port of `fujimod/crates/emulator-imaging/src/film.rs`."""

    def __init__(self, regs: dict[int, int]) -> None:
        def r(off: int) -> int:
            return int(regs.get(STILL_BASE + off, regs.get(off, 0))) & 0xFFFFFFFF

        # Default neutral gain if 0x304 not supplied (2048 = 1.0 in Q11, packed as 0x0800_0800)
        if not any(r(0x304 + 4 * i) for i in range(11)):
            gain_words = [0x08000800] * 11
        else:
            gain_words = [r(0x304 + 4 * i) for i in range(11)]

        table = [((gain_words[i // 2] >> ((i % 2) * 16)) & 8191) for i in range(22)]
        self.gain_lut = _build_bezier_lut(table, [64, 64, 128, 256, 512, 1024, 2048], 4096)

        self.matrix = np.array(
            [
                [
                    _signed(r(0x400 + row * 8), 13),
                    _signed(r(0x400 + row * 8) >> 16, 13),
                    _signed(r(0x404 + row * 8), 13),
                ]
                for row in range(3)
            ],
            dtype=np.int32,
        )

        widths = [
            16 << ((r(0x500 if i < 8 else 0x504) >> (i * 4 if i < 8 else 0)) & 7)
            for i in range(9)
        ]
        curve_pts = [((r(0x508 + (i // 2) * 4) >> ((i % 2) * 16)) & 16383) for i in range(28)]
        self.curve_lut = _build_bezier_lut(curve_pts, widths, 4096)

        self.chroma = [
            _signed(r(0x604), 13),
            _signed(r(0x604) >> 16, 13),
            _signed(r(0x608), 13),
            _signed(r(0x608) >> 16, 13),
        ]

        scale = r(0x628) & 0xFFFF
        self.tone = [
            (_signed(r(0x62C) >> 16, 13) * scale) >> 10,
            (_signed(r(0x62C), 13) * scale) >> 10,
        ]
        self.tone_fade = [r(0x63C) & 255, (r(0x63C) >> 16) & 255]

        b_word = r(0x640)
        self.bounds = [(b_word >> (8 * i)) & 255 for i in range(4)]
        self.bands = [
            (
                _signed(r(0x644 + i * 4), 11),
                (r(0x644 + i * 4) >> 16) & 1023,
            )
            for i in range(5)
        ]

        # sRGB uint8 -> 14-bit linear camera RGB LUT (matching RgbFilm::update)
        s = np.arange(256, dtype=np.float64) / 255.0
        lin = np.where(s <= 0.04045, s / 12.92, np.power((s + 0.055) / 1.055, 2.4))
        self.srgb_to_lin14 = np.clip(np.rint(lin * 4095.0 * 4.0), 0, 16383).astype(np.int32)

    def develop_srgb(self, rgb_u8: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """
        Process HxWx3 uint8 sRGB image through Film::develop.
        Returns (out_rgb_u8, out_ycbcr_u8).
        """
        w0 = self.srgb_to_lin14[rgb_u8[..., 0]]
        w1 = self.srgb_to_lin14[rgb_u8[..., 1]]
        w2 = self.srgb_to_lin14[rgb_u8[..., 2]]

        b = (3 * (w0 >> 2) + 7 * (w1 >> 2) + 6 * (w2 >> 2)) >> 4
        gain = self.gain_lut[b]
        x0 = np.minimum((w0 * gain) >> 11, 4095)
        x1 = np.minimum((w1 * gain) >> 11, 4095)
        x2 = np.minimum((w2 * gain) >> 11, 4095)

        m = self.matrix
        c_out = []
        for ch in range(3):
            val = (
                ((m[ch, 0] * x0) >> 7)
                + ((m[ch, 1] * x1) >> 7)
                + ((m[ch, 2] * x2) >> 7)
                + 4
            ) >> 3
            val = np.clip(val, 0, 4095)
            c_out.append(self.curve_lut[val] >> 6)
        r_c, g_c, b_c = c_out

        y = (((306 * r_c) >> 7) + ((601 * g_c) >> 7) + ((117 * b_c) >> 7) + 4) >> 3

        c0, c1, c2, c3 = self.chroma
        cb = np.clip(((((c2 * (b_c - y)) >> 8) + ((c3 * (r_c - y)) >> 8)) * 578) >> 10, -512, 511)
        cr = np.clip(((((c0 * (r_c - y)) >> 8) + ((c1 * (b_c - y)) >> 8)) * 730) >> 10, -512, 511)

        # Select luma band index in 0..4
        band_idx = (
            (y >= self.bounds[0]).astype(np.int32)
            + (y >= self.bounds[1]).astype(np.int32)
            + (y >= self.bounds[2]).astype(np.int32)
            + (y >= self.bounds[3]).astype(np.int32)
        )
        shifts = np.array([b[0] for b in self.bands], dtype=np.int32)[band_idx]
        gains = np.array([b[1] for b in self.bands], dtype=np.int32)[band_idx]
        f = gains + ((shifts * y) >> 8)

        lo, hi = self.tone_fade
        fade_lo = np.clip(y, 0, lo) if lo > 0 else np.ones_like(y)
        fade_hi = np.clip(255 - y, 0, hi) if hi > 0 else np.ones_like(y)
        wn = fade_lo * fade_hi
        wd = max(lo, 1) * max(hi, 1)
        t_cb = (self.tone[0] * wn) // wd
        t_cr = (self.tone[1] * wn) // wd

        cb_u8 = np.clip(128 + ((np.clip(cb + t_cb, -512, 511) * f + 512) >> 10), 0, 255).astype(np.uint8)
        cr_u8 = np.clip(128 + ((np.clip(cr + t_cr, -512, 511) * f + 512) >> 10), 0, 255).astype(np.uint8)
        y_u8 = np.clip(y, 0, 255).astype(np.uint8)

        ycbcr = np.stack([y_u8, cb_u8, cr_u8], axis=-1)

        # Full-range BT.601 YCbCr -> RGB for display/metrics
        yf = y_u8.astype(np.float32)
        cbf = cb_u8.astype(np.float32) - 128.0
        crf = cr_u8.astype(np.float32) - 128.0
        rr = np.clip(np.rint(yf + 1.402 * crf), 0, 255).astype(np.uint8)
        gg = np.clip(np.rint(yf - 0.344136 * cbf - 0.714136 * crf), 0, 255).astype(np.uint8)
        bb = np.clip(np.rint(yf + 1.772 * cbf), 0, 255).astype(np.uint8)
        out_rgb = np.stack([rr, gg, bb], axis=-1)
        return out_rgb, ycbcr


# ---------------------------------------------------------------------------
# 3. Standard 2496x853 ColorChecker + Natural Swatches + Grayscale Test Chart
# ---------------------------------------------------------------------------

COLORCHECKER_24 = [
    ("Dark Skin", (115, 82, 68)),
    ("Light Skin", (194, 150, 130)),
    ("Blue Sky", (98, 122, 157)),
    ("Foliage", (87, 108, 67)),
    ("Blue Flower", (133, 128, 177)),
    ("Bluish Green", (103, 189, 170)),
    ("Orange", (214, 126, 44)),
    ("Purplish Blue", (80, 91, 166)),
    ("Moderate Red", (193, 90, 99)),
    ("Purple", (94, 60, 108)),
    ("Yellow Green", (157, 188, 64)),
    ("Orange Yellow", (224, 163, 46)),
    ("Blue", (56, 61, 150)),
    ("Green", (70, 148, 73)),
    ("Red", (175, 54, 60)),
    ("Yellow", (231, 199, 31)),
    ("Magenta", (187, 86, 149)),
    ("Cyan", (8, 133, 161)),
    ("White 9.5", (243, 243, 242)),
    ("Neutral 8", (200, 200, 200)),
    ("Neutral 6.5", (160, 160, 160)),
    ("Neutral 5", (122, 122, 121)),
    ("Neutral 3.5", (85, 85, 85)),
    ("Black 2", (52, 52, 52)),
]


def generate_test_scene(out_path: Path, width: int = 2496, height: int = 853) -> np.ndarray:
    """
    Generate a 2496x853 standard ColorChecker 24 + skin/sky/foliage natural gradients
    + 256-level grayscale & hue sweep test chart.
    """
    canvas = np.full((height, width, 3), 24, dtype=np.uint8)

    cols, rows = 6, 4
    gx0, gy0 = 24, 24
    gw, gh = 1200, 660
    pad = 12
    cw = (gw - (cols + 1) * pad) // cols
    ch = (gh - (rows + 1) * pad) // rows

    for idx, (_name, rgb) in enumerate(COLORCHECKER_24):
        r_idx = idx // cols
        c_idx = idx % cols
        x0 = gx0 + pad + c_idx * (cw + pad)
        y0 = gy0 + pad + r_idx * (ch + pad)
        canvas[y0 : y0 + ch, x0 : x0 + cw] = rgb

    rx0, rx1 = 1248, width - 24
    rw = rx1 - rx0
    panel_h = 152
    panel_gap = 16
    t = np.linspace(0.0, 1.0, rw, dtype=np.float32)[None, :, None]

    y0 = 24
    sky_a = np.array([[[28, 66, 148]]], dtype=np.float32)
    sky_b = np.array([[[172, 214, 246]]], dtype=np.float32)
    sky = np.clip(sky_a * (1 - t) + sky_b * t, 0, 255).astype(np.uint8)
    canvas[y0 : y0 + panel_h, rx0:rx1] = sky

    y0 += panel_h + panel_gap
    skin_a = np.array([[[92, 58, 44]]], dtype=np.float32)
    skin_b = np.array([[[238, 198, 174]]], dtype=np.float32)
    skin = np.clip(skin_a * (1 - t) + skin_b * t, 0, 255).astype(np.uint8)
    canvas[y0 : y0 + panel_h, rx0:rx1] = skin

    y0 += panel_h + panel_gap
    fol_a = np.array([[[26, 62, 34]]], dtype=np.float32)
    fol_b = np.array([[[162, 198, 72]]], dtype=np.float32)
    fol = np.clip(fol_a * (1 - t) + fol_b * t, 0, 255).astype(np.uint8)
    canvas[y0 : y0 + panel_h, rx0:rx1] = fol

    y0 += panel_h + panel_gap
    hue = np.linspace(0.0, 6.0, rw, dtype=np.float32)[None, :]
    sat = np.linspace(0.95, 0.25, panel_h, dtype=np.float32)[:, None]
    val = np.full((panel_h, rw), 0.85, dtype=np.float32)
    c = val * sat
    x = c * (1.0 - np.abs((hue % 2.0) - 1.0))
    m = val - c
    rr = np.zeros_like(val)
    gg = np.zeros_like(val)
    bb = np.zeros_like(val)
    conds = [
        (hue < 1, c, x, 0),
        ((hue >= 1) & (hue < 2), x, c, 0),
        ((hue >= 2) & (hue < 3), 0, c, x),
        ((hue >= 3) & (hue < 4), 0, x, c),
        ((hue >= 4) & (hue < 5), x, 0, c),
        (hue >= 5, c, 0, x),
    ]
    for cond, rc, gc, bc in conds:
        rr = np.where(cond, rc, rr)
        gg = np.where(cond, gc, gg)
        bb = np.where(cond, bc, bb)
    rainbow = np.clip(np.stack([rr + m, gg + m, bb + m], axis=-1) * 255.0, 0, 255).astype(np.uint8)
    canvas[y0 : y0 + panel_h, rx0:rx1] = rainbow

    gy_top, gy_mid, gy_bot = 704, 766, 829
    bw = width - 48
    step_vals = np.linspace(0, 255, 16, dtype=np.float32)
    step_w = bw // 16
    for i, sv in enumerate(step_vals):
        sx0 = 24 + i * step_w
        sx1 = 24 + (i + 1) * step_w if i < 15 else width - 24
        canvas[gy_top:gy_mid, sx0:sx1] = int(round(sv))

    smooth = np.linspace(0, 255, bw, dtype=np.float32).astype(np.uint8)
    canvas[gy_mid:gy_bot, 24 : width - 24] = smooth[None, :, None]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    Image.fromarray(canvas, mode="RGB").save(out_path)
    return canvas


# ---------------------------------------------------------------------------
# 4. Metrics & 5-Up Side-by-Side Comparison Image
# ---------------------------------------------------------------------------


def compute_metrics(
    rgb: np.ndarray, ycbcr: np.ndarray, provia_rgb: np.ndarray
) -> dict[str, float]:
    """Compute RGB MAE vs PROVIA, mean HSV saturation, YCbCr chroma, monochrome score, and luma contrast."""
    rgb_f = rgb.astype(np.float32)
    mae = float(np.mean(np.abs(rgb_f - provia_rgb.astype(np.float32))))

    cmax = np.max(rgb_f, axis=-1)
    cmin = np.min(rgb_f, axis=-1)
    delta = cmax - cmin
    hsv_sat = np.where(cmax > 0, delta / np.maximum(cmax, 1.0), 0.0)
    sat_mean = float(np.mean(hsv_sat))

    cb = ycbcr[..., 1].astype(np.float32) - 128.0
    cr = ycbcr[..., 2].astype(np.float32) - 128.0
    chroma_mag = float(np.mean(np.sqrt(cb * cb + cr * cr)))

    mono_score = float(1.0 - np.mean(delta) / 255.0)
    mono_pixel_pct = float(np.mean(delta <= 2.0) * 100.0)

    y = ycbcr[..., 0].astype(np.float32)
    luma_std = float(np.std(y))
    luma_mean = float(np.mean(y))
    luma_p95_p05 = float(np.percentile(y, 95) - np.percentile(y, 5))

    return {
        "rgb_mae_vs_provia": round(mae, 2),
        "hsv_sat_mean": round(sat_mean, 4),
        "chroma_mag_mean": round(chroma_mag, 2),
        "mono_score": round(mono_score, 4),
        "mono_pixel_pct": round(mono_pixel_pct, 2),
        "luma_mean": round(luma_mean, 2),
        "luma_std_contrast": round(luma_std, 2),
        "luma_p95_p05": round(luma_p95_p05, 2),
    }


CANONICAL_5UP_ORDER = [
    ("PROVIA_REF", "PROVIA (Ref)"),
    ("ACROS", "ACROS"),
    ("CLASSIC_NEG", "CLASSIC NEG."),
    ("ETERNA", "ETERNA"),
    ("CLASSIC_CHROME", "CLASSIC CHROME"),
]


def render_5up_comparison(
    scene_rgb: np.ndarray,
    profiles: dict[str, dict[int, int]],
    out_path: Path,
    order: list[tuple[str, str]] | None = None,
    title: str | None = None,
    baseline_key: str | None = None,
) -> dict[str, dict[str, float]]:
    """Render N-up (default 5-up) comparison PNG through the exact FilmProcessor pipeline."""
    if order is None:
        order = CANONICAL_5UP_ORDER

    rendered: dict[str, tuple[np.ndarray, np.ndarray]] = {}
    for key, _label in order:
        proc = FilmProcessor(profiles[key])
        rendered[key] = proc.develop_srgb(scene_rgb)

    if baseline_key is None:
        baseline_key = "PROVIA_REF" if "PROVIA_REF" in rendered else order[0][0]
    provia_rgb = rendered[baseline_key][0]
    metrics: dict[str, dict[str, float]] = {}
    for key, _label in order:
        rgb, ycbcr = rendered[key]
        metrics[key] = compute_metrics(rgb, ycbcr, provia_rgb)

    n_tiles = len(order)
    tile_w, tile_h = 520, 178
    header_h = 44
    footer_h = 56
    gap = 12
    total_w = n_tiles * tile_w + (n_tiles + 1) * gap
    total_h = header_h + tile_h + footer_h + 2 * gap

    comp = Image.new("RGB", (total_w, total_h), (18, 18, 22))
    draw = ImageDraw.Draw(comp)
    try:
        font_title = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 18)
        font_sub = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 12)
    except Exception:
        font_title = ImageFont.load_default()
        font_sub = ImageFont.load_default()

    header_text = (
        title
        or "X100 Film Simulation 5-Up ISP Comparison (emulator-imaging/src/film.rs exact integer pipeline)"
    )
    draw.text((gap, 12), header_text, fill=(235, 235, 240), font=font_title)

    for idx, (key, label) in enumerate(order):
        x0 = gap + idx * (tile_w + gap)
        y0 = header_h
        tile = Image.fromarray(rendered[key][0], mode="RGB").resize((tile_w, tile_h), Image.Resampling.LANCZOS)
        comp.paste(tile, (x0, y0))
        draw.rectangle([x0, y0, x0 + tile_w - 1, y0 + tile_h - 1], outline=(80, 80, 92), width=1)

        m = metrics[key]
        ty = y0 + tile_h + 6
        draw.text((x0 + 4, ty), label, fill=(245, 245, 250), font=font_sub)
        draw.text(
            (x0 + 4, ty + 16),
            f"MAE:{m['rgb_mae_vs_provia']:.1f}  Sat:{m['hsv_sat_mean']:.3f}  Mono:{m['mono_pixel_pct']:.1f}%",
            fill=(185, 210, 235),
            font=font_sub,
        )
        draw.text(
            (x0 + 4, ty + 32),
            f"Y_mean:{m['luma_mean']:.1f}  Y_std:{m['luma_std_contrast']:.1f}  Chroma:{m['chroma_mag_mean']:.1f}",
            fill=(170, 175, 185),
            font=font_sub,
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    comp.save(out_path)
    return metrics


# ---------------------------------------------------------------------------
# 5. CLI Entry Point
# ---------------------------------------------------------------------------


def _print_metrics_table(metrics: dict[str, dict[str, float]]) -> None:
    print(
        f"\n  {'Profile':16s} | {'RGB MAE':>8s} | {'HSV Sat':>8s} | {'Chroma':>7s} | "
        f"{'Mono%':>7s} | {'Y Mean':>7s} | {'Y Std':>6s} | {'Y P95-P5':>8s}"
    )
    print("  " + "-" * 86)
    for k, m in metrics.items():
        print(
            f"  {k:16s} | {m['rgb_mae_vs_provia']:8.2f} | {m['hsv_sat_mean']:8.4f} | "
            f"{m['chroma_mag_mean']:7.2f} | {m['mono_pixel_pct']:6.2f}% | "
            f"{m['luma_mean']:7.2f} | {m['luma_std_contrast']:6.2f} | {m['luma_p95_p05']:8.2f}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="X100 Film Simulation ISP Register Verifier & 5-Up Color Comparison Tool (v2/v3)"
    )
    parser.add_argument("--filmsims-json", type=Path, default=DEFAULT_JSON)
    parser.add_argument("--hook-toml", type=Path, default=DEFAULT_TOML)
    parser.add_argument(
        "--inspect",
        action="append",
        default=[],
        help="Path to board-state.json or FJMPAGE2/CBOR snapshot (format: PATH or PROFILE=PATH)",
    )
    parser.add_argument(
        "--skip-inspect",
        action="store_true",
        help="Skip --inspect verification and run pure TOML/JSON + test-chart generation mode",
    )
    parser.add_argument("--scene-out", type=Path, default=DEFAULT_SCENE)
    parser.add_argument("--compare-out", type=Path, default=DEFAULT_COMPARE)
    parser.add_argument(
        "--render-from-liveview",
        action="store_true",
        help=(
            "Render comparison PNG directly from captured Live View ISP registers "
            "(0xfff21118..0xfff21260) in --inspect board-state.json files instead of JSON design values"
        ),
    )
    parser.add_argument("--skip-render", action="store_true")
    parser.add_argument("--json-report", type=Path, default=None)
    args = parser.parse_args()

    errors: list[str] = []

    if not args.filmsims_json.is_file():
        print(f"ERROR: filmsims JSON not found: {args.filmsims_json}", file=sys.stderr)
        return 1
    if not args.hook_toml.is_file():
        print(f"ERROR: hook TOML not found: {args.hook_toml}", file=sys.stderr)
        return 1

    try:
        json_profiles = load_custom_filmsims(args.filmsims_json)
        toml_profiles = parse_hook_pack_tables(args.hook_toml)
    except Exception as exc:
        print(f"ERROR: failed to load JSON/TOML inputs: {exc}", file=sys.stderr)
        return 1

    report: dict[str, Any] = {
        "hook_cave_va": f"0x{HOOK_CAVE_VA:08x}",
        "hook_lut_base_va": f"0x{HOOK_LUT_BASE_VA:08x}",
        "exr_pro_differences": EXR_PRO_DIFFERENCES,
        "toml_vs_json_check": {},
        "inspections": [],
        "render_metrics": {},
        "errors": errors,
    }

    print(
        f"=== 1. Still Hook v2/v3 LUT (0x{HOOK_LUT_BASE_VA:08x}, 30w <= 0xfff30644) "
        f"vs x100_custom_filmsims.json Consistency ==="
    )
    for idx, (pname, slot) in HOOK_INDEX_TO_PROFILE.items():
        table_va = HOOK_LUT_BASE_VA + idx * 0x80
        if pname not in toml_profiles:
            msg = f"TOML {args.hook_toml} missing LUT table for {pname} @ 0x{table_va:08x}"
            errors.append(msg)
            report["toml_vs_json_check"][pname] = {
                "slot": slot,
                "table_va": f"0x{table_va:08x}",
                "hook_words": 0,
                "exact_match": False,
                "diff_count": -1,
            }
            print(f"  slot {slot} {pname:15s} @ 0x{table_va:08x}: MISSING")
            continue

        cmp_res = compare_registers(toml_profiles[pname], json_profiles[pname], toml_profiles[pname], pname)
        diffs = cmp_res["json_vs_toml_diffs"]
        exact = len(diffs) == 0
        if not exact:
            errors.append(f"TOML vs JSON mismatch for {pname}: {len(diffs)} word(s) differ")
        report["toml_vs_json_check"][pname] = {
            "slot": slot,
            "table_va": f"0x{table_va:08x}",
            "hook_words": cmp_res["total_hook_words"],
            "exact_match": exact,
            "diff_count": len(diffs),
        }
        status = f"MATCH ({cmp_res['total_hook_words']}/{cmp_res['total_hook_words']})" if exact else f"DIFF ({len(diffs)} words)"
        print(f"  slot {slot} {pname:15s} @ 0x{table_va:08x}: {status}")

    print("\n=== EXR Pro vs EXR II Register Layout Differences ===")
    for note in EXR_PRO_DIFFERENCES:
        print(f"  - {note}")

    captured_liveview_profiles: dict[str, dict[int, int]] = {}
    captured_liveview_order: list[tuple[str, str]] = []

    if args.inspect and not args.skip_inspect:
        print("\n=== 2. Emulator Capture ISP Register Verification (Still <=0xfff30644 + Live View 0xfff21xxx) ===")
        for spec in args.inspect:
            if "=" in spec and not os.path.exists(spec):
                prof_name, p_str = spec.split("=", 1)
            else:
                prof_name, p_str = "PROVIA_REF", spec
            p = Path(p_str)
            if not p.is_file():
                msg = f"[{prof_name}] inspect file not found: {p}"
                errors.append(msg)
                print(f"  ERROR: {msg}", file=sys.stderr)
                continue
            if prof_name not in json_profiles:
                msg = f"[{prof_name}] unknown profile name (valid: {sorted(json_profiles.keys())})"
                errors.append(msg)
                print(f"  ERROR: {msg}", file=sys.stderr)
                continue

            try:
                ext = extract_board_state(p)
            except Exception as exc:
                msg = f"[{prof_name}] failed to parse {p}: {exc}"
                errors.append(msg)
                print(f"  ERROR: {msg}", file=sys.stderr)
                continue

            exp_json = json_profiles[prof_name]
            exp_toml = toml_profiles.get(prof_name)
            cmp_res = compare_registers(ext["still_regs"], exp_json, exp_toml, prof_name)
            lv_cmp = compare_liveview_registers(ext["live_isp_fff21000"], exp_json, prof_name)

            if lv_cmp["present_words"] > 0:
                captured_liveview_profiles[prof_name] = liveview_regs_to_film_regs(ext["live_isp_fff21000"])
                if not any(k == prof_name for k, _ in captured_liveview_order):
                    label = dict(CANONICAL_5UP_ORDER).get(prof_name, prof_name)
                    captured_liveview_order.append((prof_name, f"{label} (LV)"))

            # Evaluate pass/fail for this inspection
            item_errors: list[str] = []
            if ext["source_type"] == "board-state.json":
                if ext.get("failure") is not None:
                    item_errors.append(f"emulator failure={ext.get('failure')}")
                if (ext.get("unmodeled_count") or 0) > 0:
                    item_errors.append(f"unmodeled MMIO count={ext.get('unmodeled_count')}")

                if prof_name in HOOKED_PROFILE_NAMES:
                    # Must match 30/30 on Live View (or 30/30 on Still if Still was captured)
                    lv_ok = lv_cmp["all_matched"]
                    still_ok = cmp_res["hook_triggered"]
                    if not (lv_ok or still_ok):
                        item_errors.append(
                            f"register mismatch for {prof_name}: "
                            f"live_view={lv_cmp['json_exact_matches']}/{lv_cmp['total_lv_words']}, "
                            f"still={cmp_res['json_exact_matches']}/{cmp_res['total_hook_words']}"
                        )
                else:
                    # Stock baseline (PROVIA_REF): must have 30/30 live-view words present, non-zero stock color chroma,
                    # and must NOT accidentally match any hooked custom film simulation.
                    if lv_cmp["present_words"] < lv_cmp["total_lv_words"] or lv_cmp["nonzero_words"] == 0:
                        item_errors.append(
                            f"stock baseline {prof_name} missing Live View registers "
                            f"(present={lv_cmp['present_words']}/{lv_cmp['total_lv_words']})"
                        )
                    else:
                        c0 = ext["live_isp_fff21000"].get(0xFFF21210, 0)
                        c1 = ext["live_isp_fff21000"].get(0xFFF21214, 0)
                        if c0 == 0 and c1 == 0:
                            item_errors.append(
                                f"stock baseline {prof_name} has zero chroma (0xfff21210/14=0, expected stock color)"
                            )
                        for hname in HOOKED_PROFILE_NAMES:
                            h_cmp = compare_liveview_registers(ext["live_isp_fff21000"], json_profiles[hname], hname)
                            if h_cmp["all_matched"]:
                                item_errors.append(
                                    f"stock baseline {prof_name} unexpectedly matched hooked profile {hname} (30/30)"
                                )

            for err in item_errors:
                errors.append(f"[{prof_name}] {p}: {err}")

            live_mat = {
                f"0x{a:08x}": f"0x{ext['live_isp_fff21000'][a]:08x}"
                for a in range(0xFFF21118, 0xFFF21130, 4)
                if a in ext["live_isp_fff21000"]
            }
            live_chroma = {
                f"0x{a:08x}": f"0x{ext['live_isp_fff21000'][a]:08x}"
                for a in range(0xFFF21210, 0xFFF21218, 4)
                if a in ext["live_isp_fff21000"]
            }

            item = {
                "path": str(p),
                "source_type": ext["source_type"],
                "target_profile": prof_name,
                "passed": len(item_errors) == 0,
                "errors": item_errors,
                "unmodeled_count": ext.get("unmodeled_count"),
                "failure": ext.get("failure"),
                "still_nonzero_all": [(f"0x{a:08x}", f"0x{v:08x}") for a, v in ext["still_nonzero_all"]],
                "param_0xfff19000_nonzero": len(ext["param_nonzero"]),
                "hook_0xfff30304_0xfff30644_nonzero": cmp_res["nonzero_actual_words"],
                "json_exact_matches": cmp_res["json_exact_matches"],
                "toml_exact_matches": cmp_res["toml_exact_matches"],
                "hook_triggered": cmp_res["hook_triggered"],
                "live_isp_0xfff21118_0xfff2112c": live_mat,
                "live_isp_0xfff21210_0xfff21214": live_chroma,
                "live_isp_30w_check": lv_cmp,
            }
            if "guest_ram_0x00ffe5cc" in ext:
                item["guest_ram_0x00ffe5cc"] = ext["guest_ram_0x00ffe5cc"]
                item["guest_ram_0x00ffe5ec"] = ext["guest_ram_0x00ffe5ec"]
            report["inspections"].append(item)

            verdict = "PASS" if not item_errors else "FAIL"
            print(f"\n  [{prof_name}] {p} -> {verdict}")
            print(
                f"    type={ext['source_type']}  failure={ext.get('failure')}  "
                f"unmodeled={ext.get('unmodeled_count')}"
            )
            print(f"    still-processor total nonzero words: {len(ext['still_nonzero_all'])} -> {item['still_nonzero_all'][:6]}")
            print(
                f"    still 0xfff30304..0xfff30644 (30w): nonzero={cmp_res['nonzero_actual_words']}/{cmp_res['total_hook_words']}, "
                f"json_match={cmp_res['json_exact_matches']}/{cmp_res['total_hook_words']}, "
                f"toml_match={cmp_res['toml_exact_matches']}, hook_triggered={cmp_res['hook_triggered']}"
            )
            g = lv_cmp["groups"]
            print(
                f"    live-view 0xfff21118..0xfff21260 (30w): present={lv_cmp['present_words']}/{lv_cmp['total_lv_words']}, "
                f"json_match={lv_cmp['json_exact_matches']}/{lv_cmp['total_lv_words']} "
                f"(mat={g['0x400_matrix']['matched']}/6, tone={g['0x500_tone']['matched']}/16, "
                f"chroma={g['0x604_chroma']['matched']}/2, bands={g['0x640_bands']['matched']}/6), "
                f"all_matched={lv_cmp['all_matched']}"
            )
            if live_mat:
                print(f"    live-view matrix 0xfff21118..0xfff2112c: {live_mat}")
            if live_chroma:
                print(f"    live-view chroma 0xfff21210..0xfff21214: {live_chroma}")
            for err in item_errors:
                print(f"    [FAIL] {err}", file=sys.stderr)

    if not args.skip_render:
        if args.render_from_liveview:
            if not captured_liveview_profiles:
                msg = "--render-from-liveview requires at least one valid --inspect board-state.json with 0xfff21000 stub words."
                errors.append(msg)
                print(f"ERROR: {msg}", file=sys.stderr)
            else:
                print("\n=== 3. Rendering Comparison Directly From Captured Live View ISP Registers (0xfff21118..0xfff21260) ===")
                if args.scene_out.exists():
                    scene_rgb = np.array(Image.open(args.scene_out).convert("RGB"), dtype=np.uint8)
                    print(f"  Loaded existing test scene: {args.scene_out} ({scene_rgb.shape[1]}x{scene_rgb.shape[0]})")
                else:
                    scene_rgb = generate_test_scene(args.scene_out, 2496, 853)
                    print(f"  Saved test scene: {args.scene_out} ({scene_rgb.shape[1]}x{scene_rgb.shape[0]})")

                if all(k in captured_liveview_profiles for k, _ in CANONICAL_5UP_ORDER):
                    render_order = [(k, f"{lbl} (LV)") for k, lbl in CANONICAL_5UP_ORDER]
                    base_key = "PROVIA_REF"
                else:
                    render_order = captured_liveview_order
                    base_key = "PROVIA_REF" if "PROVIA_REF" in captured_liveview_profiles else render_order[0][0]

                title = (
                    f"X100 Live View Captured ISP ({len(render_order)}-Up from 0xfff21118..0xfff21260) "
                    f"— emulator-imaging/src/film.rs integer pipeline"
                )
                metrics = render_5up_comparison(
                    scene_rgb,
                    captured_liveview_profiles,
                    args.compare_out,
                    order=render_order,
                    title=title,
                    baseline_key=base_key,
                )
                report["render_mode"] = "liveview_captured"
                report["render_baseline"] = base_key
                report["render_metrics"] = metrics
                print(f"  Saved Live View captured comparison ({len(render_order)}-up): {args.compare_out}")
                _print_metrics_table(metrics)
        else:
            print("\n=== 3. Generating 2496x853 Test Scene & 5-Up Film Simulation Comparison ===")
            scene_rgb = generate_test_scene(args.scene_out, 2496, 853)
            print(f"  Saved test scene: {args.scene_out} ({scene_rgb.shape[1]}x{scene_rgb.shape[0]})")
            metrics = render_5up_comparison(scene_rgb, json_profiles, args.compare_out)
            report["render_mode"] = "json_design"
            report["render_baseline"] = "PROVIA_REF"
            report["render_metrics"] = metrics
            print(f"  Saved 5-up comparison: {args.compare_out}")
            _print_metrics_table(metrics)

    report["passed"] = len(errors) == 0
    if args.json_report:
        args.json_report.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    if errors:
        print(f"\nVERIFICATION FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
