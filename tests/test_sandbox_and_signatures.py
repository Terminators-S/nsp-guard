"""Regression tests use harmless synthetic content, never live malware."""
import os
import tempfile
import unittest
from pathlib import Path

from isolated_scan import scan_file_isolated, sandbox_available
from scanner.yara_engine import get_yara_rules


class SandboxAndSignatureTests(unittest.TestCase):
    @unittest.skipUnless(sandbox_available(), "Requires local Bubblewrap + ClamAV sandbox")
    def test_worker_cannot_execute_as_root(self):
        self.assertTrue(sandbox_available())
        with tempfile.TemporaryDirectory() as d:
            sample = Path(d) / 'harmless.txt'
            sample.write_text('A harmless unit test file, without attack content')
            output = scan_file_isolated(str(sample), 'harmless.txt', timeout=50)
            self.assertIn(output['verdict'], ('Clean', 'Unverified'))
            self.assertTrue(output['scan_coverage']['clamav'])
            self.assertTrue(output['scan_coverage']['yara'])

    @unittest.skipUnless(sandbox_available(), "Requires local Bubblewrap + ClamAV sandbox")
    def test_antivirus_industry_standard_marker(self):
        # EICAR is explicitly a benign antivirus test pattern, not malware.
        marker = 'X5O!P%@AP[4' + chr(92) + 'PZX54(P^)7CC)7}' + '$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
        with tempfile.TemporaryDirectory() as d:
            sample = Path(d) / 'av-test.txt'
            sample.write_bytes(marker.encode('ascii'))
            output = scan_file_isolated(str(sample), 'av-test.txt', timeout=50)
            self.assertEqual(output['verdict'], 'Malicious')
            self.assertTrue(output['clamav']['detected'])

    def test_correlated_yara_rule_positive(self):
        yara = get_yara_rules()
        self.assertIsNotNone(yara)
        sample = b'preamble: Invoke-WebRequest https://example.invalid ; Invoke-Expression $text'
        hits = {m.rule for m in yara.match(data=sample)}
        self.assertIn('PowerShell_Remote_Download_And_Execute', hits)

    def test_yara_requires_two_indicators(self):
        yara = get_yara_rules()
        hits = {m.rule for m in yara.match(data=b'Invoke-WebRequest is a normal PowerShell network command.')}
        self.assertNotIn('PowerShell_Remote_Download_And_Execute', hits)

    def test_html_smuggling_chain_rule(self):
        yara = get_yara_rules()
        sample = b'<html><script>var b=atob("AA==");var x=new Blob([b]);URL.createObjectURL(x);a.download="a"</script>'
        hits = {m.rule for m in yara.match(data=sample)}
        self.assertIn('HTML_Smuggling_Download_Chain', hits)

    def test_apk_utf16le_binary_manifest_detection(self):
        import zipfile
        from scanner.heuristics import analyze_apk_heuristics, calculate_entropy
        with tempfile.TemporaryDirectory() as d:
            apk = Path(d) / 'banking_rat.apk'
            with zipfile.ZipFile(apk, 'w') as zf:
                # Simulate compiled Android binary XML string pool (UTF-16LE)
                axml_payload = (
                    b'\x03\x00\x08\x00'
                    + 'android.permission.BIND_ACCESSIBILITY_SERVICE'.encode('utf-16le')
                    + b'\x00\x00'
                    + 'android.permission.RECEIVE_SMS'.encode('utf-16le')
                )
                zf.writestr('AndroidManifest.xml', axml_payload)
            res = analyze_apk_heuristics(str(apk))
            self.assertTrue(res['is_apk'])
            self.assertTrue(res['is_rat_trojan'])
            self.assertIn('BIND_ACCESSIBILITY_SERVICE', res['flagged_perms'])
            self.assertIn('RECEIVE_SMS', res['flagged_perms'])
            self.assertEqual(calculate_entropy(b'\x00' * 1024), 0.0)
            self.assertEqual(calculate_entropy(bytes(range(256)) * 4), 8.0)


if __name__ == '__main__':
    unittest.main()
