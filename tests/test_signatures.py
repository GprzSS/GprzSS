"""Signature matching, including the false positive that bit the browser scan."""
import unittest

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import signatures


SAMPLE = {
    "processes": [
        {"match": "vape", "name": "Vape", "severity": "detected"},
        {"match": "flare", "name": "Flare", "severity": "detected"},
        {"match": "loosey", "name": "Loose", "severity": "warning", "loose": True},
    ],
    "memory_strings": [
        {"match": "net.ccbluex.liquidbounce", "name": "LiquidBounce", "severity": "detected"},
    ],
}


class MatchNameTests(unittest.TestCase):
    def test_substring_matches_a_process_name(self):
        self.assertEqual(signatures.match_name("vape.lite.exe", SAMPLE)["name"], "Vape")

    def test_case_is_ignored(self):
        self.assertEqual(signatures.match_name("VAPE.EXE", SAMPLE)["name"], "Vape")

    def test_no_match_returns_none(self):
        self.assertIsNone(signatures.match_name("explorer.exe", SAMPLE))

    def test_empty_name_is_safe(self):
        self.assertIsNone(signatures.match_name("", SAMPLE))


class MatchWebTests(unittest.TestCase):
    """A URL is not a file name, so a needle has to stand as its own token."""

    def test_cloudflare_does_not_match_flare(self):
        self.assertIsNone(
            signatures.match_web("https://cloudflare.com/cdn-cgi/challenge", SAMPLE)
        )

    def test_flare_on_its_own_does_match(self):
        hit = signatures.match_web("https://flareclient.example/download", SAMPLE)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["name"], "Flare")

    def test_dotted_signature_matches_inside_a_url(self):
        hit = signatures.match_web(
            "https://example.com/path?x=net.ccbluex.liquidbounce",
            SAMPLE,
            "memory_strings",
        )
        self.assertIsNotNone(hit)
        self.assertEqual(hit["name"], "LiquidBounce")

    def test_loose_signature_matches_inside_a_longer_word(self):
        hit = signatures.match_web("xxlooseyxx", SAMPLE)
        self.assertIsNotNone(hit)

    def test_empty_text_is_safe(self):
        self.assertIsNone(signatures.match_web("", SAMPLE))


class AllMatchesTests(unittest.TestCase):
    def test_every_matching_signature_is_returned(self):
        sigs = {
            "processes": [
                {"match": "vape", "name": "Vape"},
                {"match": "lite", "name": "Lite"},
            ]
        }
        names = [h["name"] for h in signatures.all_matches("vape.lite.exe", sigs)]
        self.assertEqual(names, ["Vape", "Lite"])


class MemoryPatternTests(unittest.TestCase):
    def test_each_needle_is_produced_in_ascii_and_utf16(self):
        patterns = signatures.memory_patterns(SAMPLE)
        raw = [p[0] for p in patterns]
        self.assertIn(b"net.ccbluex.liquidbounce", raw)
        self.assertIn("net.ccbluex.liquidbounce".encode("utf-16-le"), raw)

    def test_blank_needles_are_skipped(self):
        patterns = signatures.memory_patterns({"memory_strings": [{"match": ""}]})
        self.assertEqual(patterns, [])


if __name__ == "__main__":
    unittest.main()
