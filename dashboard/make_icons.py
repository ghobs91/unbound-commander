#!/usr/bin/env python3
"""Generate the PWA icons with no third-party dependencies.

Draws a dark rounded tile with a teal ring and three connected nodes, super-
sampled 3x for antialiasing, then writes real PNGs (stdlib zlib + struct only).

Run:  python3 make_icons.py
"""
import math
import os
import struct
import zlib

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "icons")
BG = (11, 15, 20)          # #0b0f14
RING = (63, 208, 201)      # #3fd0c9
LINK = (124, 140, 255)     # #7c8cff
SS = 3                     # supersample factor


def _rounded(x, y, size, radius):
    """Point-in-rounded-square test."""
    cx = min(max(x, radius), size - radius)
    cy = min(max(y, radius), size - radius)
    dx, dy = x - cx, y - cy
    return dx * dx + dy * dy <= radius * radius


def _dist_seg(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    L = vx * vx + vy * vy
    t = 0.0 if L == 0 else max(0.0, min(1.0, (wx * vx + wy * vy) / L))
    dx, dy = px - (ax + t * vx), py - (ay + t * vy)
    return math.hypot(dx, dy)


def render(size):
    n = size * SS
    c = n / 2.0
    radius = n * 0.19
    ring_r = n * 0.285
    ring_w = n * 0.042
    node_r = n * 0.058
    link_w = n * 0.028

    # three nodes evenly spaced on the ring, first one at the top
    nodes = []
    for i in range(3):
        a = -math.pi / 2 + i * (2 * math.pi / 3)
        nodes.append((c + ring_r * math.cos(a), c + ring_r * math.sin(a)))

    # accumulate at supersampled resolution, then box-filter down
    acc = [[[0.0, 0.0, 0.0, 0.0] for _ in range(size)] for _ in range(size)]
    for yy in range(n):
        for xx in range(n):
            px, py = xx + 0.5, yy + 0.5
            if not _rounded(px, py, n, radius):
                continue
            col, alpha = BG, 1.0
            d_ring = abs(math.hypot(px - c, py - c) - ring_r)
            if d_ring <= ring_w / 2:
                col = RING
            for i in range(3):
                ax, ay = nodes[i]
                bx, by = nodes[(i + 1) % 3]
                if _dist_seg(px, py, ax, ay, bx, by) <= link_w / 2:
                    col = LINK
            for ax, ay in nodes:
                if math.hypot(px - ax, py - ay) <= node_r:
                    col = RING
            o = acc[yy // SS][xx // SS]
            o[0] += col[0] * alpha
            o[1] += col[1] * alpha
            o[2] += col[2] * alpha
            o[3] += 255.0 * alpha

    k = float(SS * SS)
    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            r, g, b, a = acc[y][x]
            row += bytes((int(r / k + 0.5), int(g / k + 0.5),
                          int(b / k + 0.5), int(a / k + 0.5)))
        rows.append(row)
    return rows


def write_png(path, rows):
    size = len(rows)
    raw = b"".join(b"\x00" + bytes(r) for r in rows)

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 9))
           + chunk(b"IEND", b""))
    with open(path, "wb") as fh:
        fh.write(png)
    return len(png)


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for name, size in (("icon-192.png", 192), ("icon-512.png", 512),
                       ("apple-touch-icon.png", 180), ("favicon-64.png", 64)):
        n = write_png(os.path.join(OUT, name), render(size))
        print("wrote %-24s %5dpx  %6d bytes" % (name, size, n))
