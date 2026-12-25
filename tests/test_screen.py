import struct
import zlib
from unittest import TestCase
from unittest.mock import patch

from vmhand import screen
from vmhand.policy import Denied
from vmhand.screen import normalize


SIG = b'\x89PNG\r\n\x1a\n'


def chunk(kind, payload=b''):
    return (struct.pack('>I', len(payload)) + kind + payload +
            struct.pack('>I', zlib.crc32(kind + payload)))


def header(w=1, h=1, depth=8, color=2, compression=0, filtering=0, interlace=0):
    return chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, depth, color, compression, filtering, interlace))


ROW = b'\0\xff\x80\x10'
STREAM = zlib.compress(ROW)
IDAT = chunk(b'IDAT', STREAM)
END = chunk(b'IEND')
PNG = SIG + header() + IDAT + END
TEXT = chunk(b'tEXt', b'Comment\0private')


class ScreenTests(TestCase):
    def denied(self, *inputs):
        for i, raw in enumerate(inputs):
            with self.subTest(i=i), self.assertRaisesRegex(Denied, '^invalid_screenshot$'):
                normalize(raw)

    def test_rgb_and_rgba_all_filters(self):
        self.assertEqual(normalize(PNG), (PNG, 1, 1))
        rows = b''.join(bytes([f]) + b'\xff' * 12 for f in range(5))
        png = SIG + header(3, 5, color=6) + chunk(b'IDAT', zlib.compress(rows)) + END
        self.assertEqual(normalize(png), (png, 3, 5))

    def test_strip_and_merge(self):
        metadata = (chunk(b'gAMA', struct.pack('>I', 45455)) + chunk(b'sRGB', b'\0') +
                    chunk(b'pHYs', struct.pack('>IIB', 3780, 3780, 1)) + TEXT)
        parts = b''.join(chunk(b'IDAT', bytes([c])) for c in STREAM)
        raw = SIG + header() + metadata + chunk(b'IDAT') + parts + TEXT + END
        self.assertEqual(normalize(raw), (PNG, 1, 1))

    def test_framing_and_crc(self):
        self.denied(None, 'png', bytearray(PNG), b'', b'x' + PNG[1:], PNG + b'x', PNG + PNG,
                    SIG + b'\xff' * 12, SIG + chunk(b'IHDR') + IDAT + END,
                    PNG[:-12] + chunk(b'IEND', b'x'))
        self.denied(*(PNG[:i] for i in range(len(PNG))))
        raw = SIG + header() + TEXT + IDAT + END
        for i in range(len(raw)):
            self.denied(raw[:i] + bytes([raw[i] ^ 1]) + raw[i+1:])

    def test_structure(self):
        self.denied(*(SIG + body + END for body in (
            IDAT, TEXT + header() + IDAT, header(), header() + chunk(b'IDAT'),
            header() * 2 + IDAT, header() + IDAT + TEXT + chunk(b'IDAT'),
            header() + IDAT + chunk(b'sRGB', b'\0'), header() + IDAT + END)))

    def test_unsupported_metadata(self):
        bad = [chunk(k, b'x') for k in (b'PLTE', b'acTL', b'tRNS', b'iCCP', b'zTXt', b'aaAa', b'ABCD')]
        bad += [chunk(b'tEXt', b'notext'), chunk(b'tEXt', b'\0value'), chunk(b'pHYs'),
                chunk(b'gAMA', bytes(4)), chunk(b'sRGB', b'\x04'), chunk(b'sRGB', b'\0') * 2]
        self.denied(*(SIG + header() + meta + IDAT + END for meta in bad))

    def test_header_policy(self):
        bad = [header(0), header(h=0), header(8193), header(h=8193), header(8192, 8192),
               header(depth=16), header(compression=1), header(filtering=1), header(interlace=1)]
        bad.extend(header(color=c) for c in (0, 1, 3, 4, 5, 7))
        with patch.object(screen, '_validate_rows', side_effect=AssertionError):
            self.denied(*(SIG + hdr + IDAT + END for hdr in bad))

    def test_resource_limits(self):
        with patch.object(screen, 'MAX_BYTES', len(PNG) - 1):
            self.denied(PNG)
        with patch.object(screen, '_MAX_CHUNKS', 3):
            self.assertEqual(normalize(PNG), (PNG, 1, 1))
            self.denied(SIG + header() + TEXT + IDAT + END)

    def test_stream_and_scanline_limits(self):
        bad = [b'not zlib', STREAM[:-1], STREAM + b'x', STREAM + zlib.compress(b''),
               STREAM[:-1] + bytes([STREAM[-1] ^ 1]), zlib.compress(ROW[:-1]),
               zlib.compress(ROW + b'x'), zlib.compress(bytes(1000000)), zlib.compress(b'\x05abc')]
        self.denied(*(SIG + header() + chunk(b'IDAT', data) + END for data in bad))
        self.denied(PNG[:-12] + chunk(b'IDAT', STREAM) + END)

    def test_filter_across_decode_blocks(self):
        # Stride 301 does not divide the decoder's output block size.
        rows = (b'\x04' + b'\xff' * 300) * 1000
        prefix = SIG + header(100, 1000)
        good = prefix + chunk(b'IDAT', zlib.compress(rows)) + END
        self.assertEqual(normalize(good), (good, 100, 1000))
        bad = rows[:-301] + b'\xff' * 301
        self.denied(prefix + chunk(b'IDAT', zlib.compress(bad)) + END)
