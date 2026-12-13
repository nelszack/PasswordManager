"""Store an ICO's large images as PNG instead of uncompressed bitmaps.

Usage (after ImageMagick writes the icon, see assets/README.md):
    python3 scripts/png_ico_entries.py assets/password-manager.ico

ImageMagick writes every size as a 32-bit BMP, so the 256 and 128 px images
alone take 330 KB. Windows Vista and later read PNG entries of any size; this
keeps the pixels and the smaller bitmap entries unchanged.
"""
import struct
import sys
import zlib


def png(width, height, rgba_rows):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    raw = b"".join(b"\x00" + row for row in rgba_rows)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def bmp_to_rows(entry, width, height):
    header, = struct.unpack("<I", entry[:4])
    w, h2, planes, bpp = struct.unpack("<iiHH", entry[4:16])
    assert (w, h2, bpp) == (width, height * 2, 32), (w, h2, bpp)
    pixels = entry[header:header + width * height * 4]
    rows = []
    for y in range(height - 1, -1, -1):  # bottom-up
        row = bytearray(pixels[y * width * 4:(y + 1) * width * 4])
        for x in range(width):
            b, g, r, a = row[4 * x:4 * x + 4]
            row[4 * x:4 * x + 4] = bytes((r, g, b, a))
        rows.append(bytes(row))
    return rows


def main(path, min_size=128):
    data = open(path, "rb").read()
    _, kind, count = struct.unpack("<HHH", data[:6])
    entries = []
    for i in range(count):
        w, h, colors, reserved, planes, bpp, size, offset = struct.unpack("<BBBBHHII", data[6 + 16 * i:22 + 16 * i])
        body = data[offset:offset + size]
        width, height = w or 256, h or 256
        if width >= min_size and not body.startswith(b"\x89PNG"):
            body = png(width, height, bmp_to_rows(body, width, height))
        entries.append((w, h, colors, reserved, planes, bpp, body))
    offset = 6 + 16 * count
    out = bytearray(struct.pack("<HHH", 0, kind, count))
    for w, h, colors, reserved, planes, bpp, body in entries:
        out += struct.pack("<BBBBHHII", w, h, colors, reserved, planes, bpp, len(body), offset)
        offset += len(body)
    for *_, body in entries:
        out += body
    open(path, "wb").write(out)


if __name__ == "__main__":
    main(sys.argv[1])
