"""Parsers that read undocumented Windows formats."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules import prefetch, usn


class PrefetchTests(unittest.TestCase):
    def _write(self, tmp_path, version=30, name="VAPE.EXE"):
        """Build a minimal header that passes the magic and version checks."""
        data = bytearray(1024)
        struct.pack_into("<I", data, 0, version)
        data[4:8] = b"SCCA"
        struct.pack_into("<I", data, 0x84, 0x200)  # name offset
        encoded = name.encode("utf-16-le")
        data[0x200 : 0x200 + len(encoded)] = encoded
        path = tmp_path / (name.lower() + "-12345678.pf")
        path.write_bytes(bytes(data))
        return str(path)

    def test_executable_name_is_read_from_the_name_block(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = self._write(Path(directory))
            record = prefetch._read_prefetch(path)
        self.assertIsNotNone(record)
        self.assertEqual(record["name"], "VAPE.EXE")

    def test_a_file_that_is_not_prefetch_returns_none(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "junk.pf"
            path.write_bytes(b"not a prefetch file at all")
            self.assertIsNone(prefetch._read_prefetch(str(path)))

    def test_missing_file_is_safe(self):
        self.assertIsNone(prefetch._read_prefetch("C:\\does\\not\\exist.pf"))

    def test_name_falls_back_to_the_file_name_when_the_header_is_short(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            data = bytearray(84)
            struct.pack_into("<I", data, 0, 30)
            data[4:8] = b"SCCA"
            path = Path(directory) / "fallback-9abcdef0.pf"
            path.write_bytes(bytes(data))
            record = prefetch._read_prefetch(str(path))
        self.assertEqual(record["name"], "fallback.EXE")


class UsnTests(unittest.TestCase):
    def test_a_csv_row_is_split_into_fields(self):
        line = '"12345", "vape.exe", "0x80000200", "2026-11-27 10:00", "", "x"'
        record = usn._parse(line)
        self.assertEqual(record["file"], "vape.exe")
        self.assertEqual(record["reason"], "0x80000200")

    def test_a_short_row_returns_none(self):
        self.assertIsNone(usn._parse("too,short"))

    def test_a_row_without_a_reason_keeps_an_empty_reason(self):
        record = usn._parse('"1", "a.exe", "nonsense", "2026-01-01", "", "x"')
        self.assertEqual(record["reason"], "")


if __name__ == "__main__":
    unittest.main()
