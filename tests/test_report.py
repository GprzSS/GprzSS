"""The markdown report and the verdict ladder."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.finding import Finding, CLEAN, WARNING, DETECTED, INFO, sort_findings
from core.scan import ScanSession


def build(findings):
    session = ScanSession(id="test")
    session.findings = findings
    session.state = "done"
    return session


class VerdictTests(unittest.TestCase):
    def test_clean_when_nothing_is_flagged(self):
        session = build([Finding(module="m", title="ok", severity=CLEAN)])
        self.assertEqual(session.verdict(), CLEAN)

    def test_one_detection_wins_over_warnings(self):
        session = build(
            [
                Finding(module="m", title="w", severity=WARNING),
                Finding(module="m", title="d", severity=DETECTED),
            ]
        )
        self.assertEqual(session.verdict(), DETECTED)

    def test_info_does_not_raise_the_verdict(self):
        session = build([Finding(module="m", title="i", severity=INFO)])
        self.assertEqual(session.verdict(), CLEAN)

    def test_empty_scan_is_clean(self):
        self.assertEqual(build([]).verdict(), CLEAN)


class SortTests(unittest.TestCase):
    def test_detected_findings_come_first(self):
        ordered = sort_findings(
            [
                Finding(module="a", title="clean", severity=CLEAN),
                Finding(module="b", title="detected", severity=DETECTED),
                Finding(module="c", title="warn", severity=WARNING),
            ]
        )
        self.assertEqual([f.severity for f in ordered], [DETECTED, WARNING, CLEAN])


class MarkdownTests(unittest.TestCase):
    def test_report_names_the_verdict_and_the_finding(self):
        session = build(
            [
                Finding(
                    module="memory",
                    title="Vape found in javaw.exe memory",
                    detail="0x7FF6A000",
                    severity=DETECTED,
                    category="suspicious",
                    signature="com.vape",
                )
            ]
        )
        report = session.markdown()
        self.assertIn("DETECTED", report)
        self.assertIn("Vape found in javaw.exe memory", report)
        self.assertIn("Suspicious Entries", report)

    def test_report_omits_sections_that_have_nothing_in_them(self):
        session = build([Finding(module="system", title="ok", severity=INFO, category="overview")])
        report = session.markdown()
        self.assertIn("Overview", report)
        self.assertNotIn("Suspicious Entries", report)

    def test_long_detail_is_truncated(self):
        session = build(
            [
                Finding(
                    module="x",
                    title="long",
                    detail="a" * 900,
                    severity=WARNING,
                    category="suspicious",
                )
            ]
        )
        self.assertLess(len(session.markdown()), 1400)


class CountTests(unittest.TestCase):
    def test_counts_group_by_severity(self):
        session = build(
            [
                Finding(module="m", title="a", severity=DETECTED),
                Finding(module="m", title="b", severity=WARNING),
                Finding(module="m", title="c", severity=WARNING),
            ]
        )
        counts = session.counts()
        self.assertEqual(counts[DETECTED], 1)
        self.assertEqual(counts[WARNING], 2)


if __name__ == "__main__":
    unittest.main()
