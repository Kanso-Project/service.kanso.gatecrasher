# -*- coding: utf-8 -*-
"""100% pure-Python QR Code (ISO/IEC 18004 Byte-mode, Versions 1-10) PNG generator & LAN IP probe."""
from __future__ import annotations

import hashlib
from pathlib import Path
import socket
import struct
import zlib

# GF(256) with primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]

# Version 1..10 Error Correction Level L table:
# version: (total_data_codewords, ec_per_block, [(num_blocks, data_cw_per_block), ...])
_VERSION_L_TABLE: dict[int, tuple[int, int, list[tuple[int, int]]]] = {
    1: (19, 7, [(1, 19)]),
    2: (34, 10, [(1, 34)]),
    3: (55, 15, [(1, 55)]),
    4: (80, 20, [(1, 80)]),
    5: (108, 26, [(1, 108)]),
    6: (136, 18, [(2, 68)]),
    7: (156, 20, [(2, 78)]),
    8: (194, 24, [(2, 97)]),
    9: (232, 30, [(2, 116)]),
    10: (274, 18, [(2, 68), (2, 69)]),
}

# Alignment pattern center coordinates for Versions 1..10
_ALIGNMENT_COORDS: dict[int, list[int]] = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
}


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        factor = [1, _GF_EXP[i]]
        nxt = [0] * (len(poly) + 1)
        for p_idx, p_val in enumerate(poly):
            for f_idx, f_val in enumerate(factor):
                nxt[p_idx + f_idx] ^= _gf_mul(p_val, f_val)
        poly = nxt
    return poly


def _rs_encode(data: list[int], ec_count: int) -> list[int]:
    gen = _rs_generator(ec_count)
    rem = [0] * ec_count
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for idx in range(ec_count):
                rem[idx] ^= _gf_mul(gen[idx + 1], factor)
    return rem


def _select_version(byte_len: int) -> int:
    for version in range(1, 11):
        total_cw = _VERSION_L_TABLE[version][0]
        count_bits = 8 if version <= 9 else 16
        max_bytes = (total_cw * 8 - 4 - count_bits) // 8
        if byte_len <= max_bytes:
            return version
    raise ValueError(f"QR payload too long ({byte_len} bytes; max 271 bytes)")


def _encode_data_codewords(payload: bytes, version: int) -> list[int]:
    total_cw, _, _ = _VERSION_L_TABLE[version]
    count_bits = 8 if version <= 9 else 16

    bits: list[int] = []
    # Mode indicator: Byte mode = 0100
    for b in (0, 1, 0, 0):
        bits.append(b)
    # Character count
    for shift in range(count_bits - 1, -1, -1):
        bits.append((len(payload) >> shift) & 1)
    # Payload bytes
    for byte in payload:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)

    max_bits = total_cw * 8
    # Terminator up to 4 zero bits
    term = min(4, max_bits - len(bits))
    bits.extend([0] * term)
    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    codewords: list[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        codewords.append(val)

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(codewords) < total_cw:
        codewords.append(pad_bytes[pad_idx % 2])
        pad_idx += 1
    return codewords


def _interleave_blocks(data_cw: list[int], version: int) -> list[int]:
    _, ec_per_block, groups = _VERSION_L_TABLE[version]
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for num_blocks, cw_per_block in groups:
        for _ in range(num_blocks):
            block = data_cw[offset : offset + cw_per_block]
            offset += cw_per_block
            data_blocks.append(block)
            ec_blocks.append(_rs_encode(block, ec_per_block))

    result: list[int] = []
    max_data_len = max(len(b) for b in data_blocks)
    for idx in range(max_data_len):
        for block in data_blocks:
            if idx < len(block):
                result.append(block[idx])
    for idx in range(ec_per_block):
        for block in ec_blocks:
            result.append(block[idx])
    return result


def _format_bits(mask: int) -> int:
    # EC Level L = 01
    data = (0b01 << 3) | (mask & 0x7)
    rem = data << 10
    for shift in range(14, 9, -1):
        if rem & (1 << shift):
            rem ^= 0x537 << (shift - 10)
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(version: int) -> int:
    rem = version << 12
    for shift in range(17, 11, -1):
        if rem & (1 << shift):
            rem ^= 0x1F25 << (shift - 12)
    return (version << 12) | rem


def _build_base_matrix(version: int) -> tuple[list[list[int]], list[list[bool]]]:
    size = 17 + 4 * version
    grid = [[0] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            reserved[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if 0 <= dr <= 6 and 0 <= dc <= 6:
                    dark = (
                        dr in (0, 6)
                        or dc in (0, 6)
                        or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                    set_func(r, c, 1 if dark else 0)
                else:
                    set_func(r, c, 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        set_func(6, i, bit)
        set_func(i, 6, bit)

    # Alignment patterns
    coords = _ALIGNMENT_COORDS[version]
    for r_c in coords:
        for c_c in coords:
            if reserved[r_c][c_c]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_func(r_c + dr, c_c + dc, 1 if dark else 0)

    # Reserve format info areas + dark module
    for i in range(9):
        if not reserved[8][i]:
            set_func(8, i, 0)
        if not reserved[i][8]:
            set_func(i, 8, 0)
    for i in range(8):
        set_func(8, size - 1 - i, 0)
        set_func(size - 1 - i, 8, 0)
    set_func(size - 8, 8, 1)

    # Version info for Version >= 7
    if version >= 7:
        vbits = _version_bits(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    return grid, reserved


def _apply_format_info(grid: list[list[int]], mask: int) -> None:
    size = len(grid)
    fbits = _format_bits(mask)
    for i in range(6):
        bit = (fbits >> i) & 1
        grid[8][i] = bit
        grid[size - 1 - i][8] = bit
    grid[8][7] = (fbits >> 6) & 1
    grid[size - 7][8] = (fbits >> 6) & 1
    grid[8][8] = (fbits >> 7) & 1
    grid[8][size - 8] = (fbits >> 7) & 1
    grid[7][8] = (fbits >> 8) & 1
    grid[8][size - 7] = (fbits >> 8) & 1
    for i in range(9, 15):
        bit = (fbits >> i) & 1
        grid[14 - i][8] = bit
        grid[8][size - 15 + i] = bit


def _mask_predicate(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return (r // 2 + c // 3) % 2 == 0
    if mask == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _penalty_score(grid: list[list[int]]) -> int:
    size = len(grid)
    score = 0
    # Adjacent modules in row/column
    for r in range(size):
        run = 1
        for c in range(1, size):
            if grid[r][c] == grid[r][c - 1]:
                run += 1
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
            else:
                run = 1
    for c in range(size):
        run = 1
        for r in range(1, size):
            if grid[r][c] == grid[r - 1][c]:
                run += 1
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
            else:
                run = 1
    # 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = grid[r][c]
            if v == grid[r][c + 1] == grid[r + 1][c] == grid[r + 1][c + 1]:
                score += 3
    return score


def build_qr_matrix(text: str) -> list[list[int]]:
    """Encode UTF-8 text into a QR matrix (1 = dark module, 0 = light module)."""
    payload = text.encode("utf-8")
    version = _select_version(len(payload))
    data_cw = _encode_data_codewords(payload, version)
    stream_cw = _interleave_blocks(data_cw, version)

    bits: list[int] = []
    for cw in stream_cw:
        for shift in range(7, -1, -1):
            bits.append((cw >> shift) & 1)

    base_grid, reserved = _build_base_matrix(version)
    size = len(base_grid)

    # Place data bits in zig-zag columns
    bit_idx = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if not reserved[r][c]:
                    val = bits[bit_idx] if bit_idx < len(bits) else 0
                    base_grid[r][c] = val
                    bit_idx += 1
        col -= 2
        upward = not upward

    best_grid: list[list[int]] | None = None
    best_score = 10**9
    for mask in range(8):
        cand = [row[:] for row in base_grid]
        for r in range(size):
            for c in range(size):
                if not reserved[r][c] and _mask_predicate(mask, r, c):
                    cand[r][c] ^= 1
        _apply_format_info(cand, mask)
        score = _penalty_score(cand)
        if score < best_score:
            best_score = score
            best_grid = cand
    assert best_grid is not None
    return best_grid


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack("!I", len(data)) + chunk_type + data + struct.pack("!I", crc)


def render_qr_png_bytes(text: str, scale: int = 8, quiet_zone: int = 4) -> bytes:
    """Render text as a valid grayscale PNG QR code using Python stdlib only."""
    matrix = build_qr_matrix(text)
    scale = max(2, int(scale))
    quiet = max(4, int(quiet_zone))
    mod_count = len(matrix) + 2 * quiet
    img_size = mod_count * scale

    rows_raw = bytearray()
    white_row = bytes([255]) * img_size
    for _ in range(quiet * scale):
        rows_raw.append(0)  # PNG filter type 0
        rows_raw.extend(white_row)

    for row in matrix:
        line = bytearray([255] * (quiet * scale))
        for cell in row:
            px = 0 if cell else 255
            line.extend([px] * scale)
        line.extend([255] * (quiet * scale))
        line_bytes = bytes(line)
        for _ in range(scale):
            rows_raw.append(0)
            rows_raw.extend(line_bytes)

    for _ in range(quiet * scale):
        rows_raw.append(0)
        rows_raw.extend(white_row)

    ihdr = struct.pack("!IIBBBBB", img_size, img_size, 8, 0, 0, 0, 0)
    idat = zlib.compress(bytes(rows_raw), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def write_qr_png(text: str, output_dir: str | Path, scale: int = 8, prune_stale: bool = True) -> Path:
    """Write a QR PNG to a hashed filename (gatecrasher_qr_<hash8>.png) and prune stale files."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]
    target = out_dir / f"gatecrasher_qr_{digest}.png"

    if prune_stale:
        for old_file in out_dir.glob("gatecrasher_qr_*.png"):
            if old_file.name != target.name:
                try:
                    old_file.unlink(missing_ok=True)
                except OSError:
                    pass

    png_bytes = render_qr_png_bytes(text, scale=scale, quiet_zone=4)
    target.write_bytes(png_bytes)
    return target


def detect_lan_ip() -> str:
    """Resolve active local LAN IP via a non-transmitting UDP socket probe (fallback 127.0.0.1)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            # RFC 5737 TEST-NET-1 documentation IP; UDP connect does not transmit packets
            sock.connect(("192.0.2.1", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("0."):
                return ip
    except OSError:
        pass
    return "127.0.0.1"
