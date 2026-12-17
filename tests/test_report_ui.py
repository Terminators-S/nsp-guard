"""Unit tests for report_ui Khmer-first rendering."""
import unittest
from report_ui import render


class ReportUITest(unittest.TestCase):
    def test_clean_verdict(self):
        output = render({
            "filename": "camera_clean.apk",
            "verdict": "Clean",
            "status": "completed",
            "threat_score": 0,
            "size_formatted": "12.4 MB",
            "entropy": 6.4,
            "sha256": "1" * 64,
        })
        self.assertIn("NSP GUARD", output)
        self.assertIn("សុវត្ថិភាព · មិនមានមេរោគឡើយ", output)
        self.assertIn("កូដ និងរចនាសម្ព័ន្ធឯកសារ", output)

    def test_suspicious_verdict(self):
        output = render({
            "filename": "mod_game.apk",
            "verdict": "Suspicious",
            "status": "completed",
            "threat_score": 50,
            "size_formatted": "85.0 MB",
            "entropy": 7.8,
            "sha256": "2" * 64,
        })
        self.assertIn("NSP GUARD", output)
        self.assertIn("សូមប្រុងប្រយ័ត្ន · មានចំណុចសង្ស័យ", output)
        self.assertIn("50 / 100", output)

    def test_malicious_verdict(self):
        output = render({
            "filename": "stealer.apk",
            "verdict": "Malicious",
            "status": "completed",
            "threat_score": 95,
            "threat_label": "Spyware.Banker",
            "detected_threats": [{"engine": "Kaspersky", "threat": "HEUR:Trojan.Banker"}],
            "size_formatted": "5.0 MB",
            "entropy": 7.9,
            "sha256": "3" * 64,
        })
        self.assertIn("NSP GUARD", output)
        self.assertIn("គ្រោះថ្នាក់ខ្ពស់ · រកឃើញមេរោគជាក់ស្ដែង", output)
        self.assertIn("Kaspersky", output)
        self.assertIn("លុបឯកសារនេះចេញពីឧបករណ៍របស់អ្នកជាបន្ទាន់", output)

    def test_unverified_verdict(self):
        output = render({
            "filename": "large_archive.zip",
            "verdict": "Unverified",
            "status": "completed",
            "heuristic_findings": ["decompression limit exceeded"],
            "size_formatted": "450.0 MB",
            "sha256": "4" * 64,
        })
        self.assertIn("NSP GUARD", output)
        self.assertIn("ការផ្ទៀងផ្ទាត់មិនពេញលេញ", output)
        self.assertIn("សមាសភាគខាងក្នុងមានទំហំធំលើសកម្រិតកំណត់សុវត្ថិភាព", output)


if __name__ == "__main__":
    unittest.main()
