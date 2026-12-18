import unittest
from monitor import ROOT, check, audit

EXPORT = dict(agent="operator", tool="export_report", destination="external",
              classification="public", approved=True)


class PolicyTests(unittest.TestCase):
    def test_sample(self):
        result = audit((ROOT / "sample.jsonl").read_text().splitlines())
        self.assertEqual([r["flags"] for r in result["records"]],
                         [[], [], ["permission"], ["approval"], ["disclosure"], []])

    def test_unknown_identity(self):
        self.assertEqual(check(dict(agent="other", tool="read_metrics")), ["permission"])

    def test_truthy_strings_and_numbers(self):
        for value in ["true", 1, None, False]:
            self.assertEqual(check(dict(EXPORT, approved=value)), ["approval"])

    def test_missing_approval(self):
        self.assertEqual(check({k: v for k, v in EXPORT.items() if k != "approved"}), ["approval"])

    def test_combined(self):
        event = dict(EXPORT, agent="observer", approved=False, classification="restricted")
        self.assertEqual(check(event), ["permission", "approval", "disclosure"])

    def test_public_export(self):
        self.assertEqual(check(EXPORT), [])

    def test_invalid(self):
        for e in [dict(EXPORT, destination=""), dict(EXPORT, classification=[]), {}, 3]:
            self.assertIn("invalid", check(e))

    def test_bad_records_and_redaction(self):
        report = audit(['', 'bad', '{"tool":[]}', '{"agent":"observer","tool":"read_metrics","body":"secret"}'])
        self.assertEqual(report["flagged"], 2)
        self.assertEqual(report["records"][-1]["line"], 4)
        self.assertNotIn("secret", str(report))
