"""Validate a bounded vendor PNG in memory, retaining only critical image data."""
import struct
import zlib

from .policy import Denied


_SIGNATURE = b'\x89PNG\r\n\x1a\n'
MAX_BYTES = 32 * 1024 * 1024
MAX_DIMENSION = 8192
MAX_PIXELS = 16 * 1024 * 1024
_MAX_CHUNKS = 8192
_INVALID = 'invalid_screenshot'


def _check(ok):
    if not ok:
        raise Denied(_INVALID)


def _metadata(kind, data, seen, after_data):
    # Never decompress metadata or accept transparency, animation or private chunks.
    if kind == b'tEXt':
        _check(2 <= len(data) <= 65536)
        key, sep, value = bytes(data).partition(b'\0')
        _check(sep and 1 <= len(key) <= 79 and b'\0' not in value)
        _check(key.strip(b' ') == key and b'  ' not in key and
               all(32 <= c <= 126 or c >= 161 for c in key))
        return
    _check(not after_data and kind not in seen)
    seen.add(kind)
    if kind == b'pHYs':
        _check(len(data) == 9 and data[8] <= 1)
    elif kind == b'sRGB':
        _check(len(data) == 1 and data[0] <= 3)
    elif kind == b'gAMA':
        _check(len(data) == 4 and 0 < int.from_bytes(data, 'big') <= 0x7fffffff)
    elif kind == b'cHRM':
        _check(len(data) == 32 and all(n <= 0x7fffffff for n in struct.unpack('>8I', data)))
    else:
        raise Denied(_INVALID)


def _validate_rows(parts, stride, height):
    decoder = zlib.decompressobj()
    expected = stride * height
    count = 0
    # Bound both decoded blocks and the unconsumed input copied by zlib.
    for part in parts:
        for start in range(0, len(part), 65536):
            pending = part[start:start + 65536]
            while pending:
                _check(not decoder.eof)
                block = decoder.decompress(pending, min(262144, expected - count + 1))
                _check(not decoder.unused_data and count + len(block) <= expected)
                _check(all(f <= 4 for f in block[(-count) % stride::stride]))
                count += len(block)
                pending = decoder.unconsumed_tail
    _check(decoder.eof and count == expected)


def normalize(raw: bytes) -> tuple[bytes, int, int]:
    """Return (metadata-free PNG, width, height), or raise Denied."""
    _check(type(raw) is bytes and len(raw) <= MAX_BYTES and raw.startswith(_SIGNATURE))
    view = memoryview(raw)
    pos = len(_SIGNATURE)
    parts = []
    seen = set()
    closed = False
    for index in range(_MAX_CHUNKS):
        _check(pos + 12 <= len(raw))
        size, kind = struct.unpack_from('>I4s', raw, pos)
        end = pos + 8 + size
        _check(end + 4 <= len(raw))
        _check(zlib.crc32(view[pos + 4:end]) == struct.unpack_from('>I', raw, end)[0])
        data = view[pos + 8:end]
        pos = end + 4
        if index == 0:
            _check(kind == b'IHDR' and size == 13)
            width, height, depth, color, compression, filtering, interlace = struct.unpack('>IIBBBBB', data)
            _check(0 < width <= MAX_DIMENSION and 0 < height <= MAX_DIMENSION)
            _check(width * height <= MAX_PIXELS and depth == 8 and color in (2, 6))
            _check(compression == filtering == interlace == 0)
            header = view[:pos]
        elif kind == b'IDAT':
            _check(not closed)
            parts.append(data)
        elif kind == b'IEND':
            _check(parts and size == 0 and pos == len(raw))
            try:
                _validate_rows(parts, 1 + width * (3 if color == 2 else 4), height)
            except zlib.error:
                raise Denied(_INVALID) from None
            # Merge consecutive IDATs; never forward ancillary chunks or their payloads.
            length = 0
            crc = zlib.crc32(b'IDAT')
            for part in parts:
                length += len(part)
                crc = zlib.crc32(part, crc)
            png = b''.join((header, struct.pack('>I4s', length, b'IDAT'), *parts,
                            struct.pack('>I', crc), view[pos - 12:]))
            return png, width, height
        else:
            closed = bool(parts)
            _metadata(kind, data, seen, closed)
    raise Denied(_INVALID)
