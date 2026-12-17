"""Offline scanner safety regressions: never execute or upload malware samples."""
import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from scanner import pipeline, url_scanner

class ScanSafetyTests(unittest.TestCase):
    def scan(self, vt, yara_scanned=True):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / 'ordinary.txt'
            f.write_text('ordinary harmless text for regression test')
            with patch.object(pipeline, 'query_virustotal', new=AsyncMock(return_value=vt)), patch.object(pipeline, 'query_malware_bazaar', new=AsyncMock(return_value=None)), patch.object(pipeline, 'scan_with_clamav', return_value={'scanned':False,'detected':False}), patch.object(pipeline, 'scan_with_yara', return_value={'scanned':yara_scanned,'detected':False,'matches':[]}):
                return asyncio.run(pipeline.scan_file_pipeline(str(f)))

    def test_unknown_hash_without_antivirus_is_unverified(self):
        r=self.scan(None, yara_scanned=False)
        self.assertEqual(r['verdict'], 'Unverified')
        self.assertFalse(r['scan_coverage']['clamav'])

    def test_completed_vendor_check_no_detections(self):
        vt={'found':True,'total':70,'malicious':0,'suspicious':0,'harmless':55,'undetected':15,'flagged_vendors':[]}
        self.assertEqual(self.scan(vt)['verdict'], 'Clean')

    def test_url_outage_not_reported_safe(self):
        with patch.object(url_scanner, 'query_virustotal_url', new=AsyncMock(return_value=None)), patch.object(url_scanner, 'query_urlhaus', new=AsyncMock(return_value=None)), patch.object(url_scanner, 'resolve_redirects', side_effect=AssertionError('unsafe URL fetch')):
            r=asyncio.run(url_scanner.scan_url_pipeline('http://example.invalid/login'))
            self.assertEqual(r['verdict'], 'Unverified')

    def test_single_obscure_vendor_false_positive_is_filtered_to_clean(self):
        vt={'found':True,'total':70,'malicious':1,'suspicious':0,'harmless':55,'undetected':14,'flagged_vendors':[{'engine':'ObscureAV','category':'malicious','result':'Generic.Heur'}]}
        r=self.scan(vt)
        self.assertEqual(r['verdict'], 'Clean')
        self.assertEqual(r['threat_score'], 0)

    def test_priority_vendor_hit_is_suspicious(self):
        vt={'found':True,'total':70,'malicious':1,'suspicious':0,'harmless':55,'undetected':14,'flagged_vendors':[{'engine':'Microsoft','category':'malicious','result':'Trojan:Win32/Wacatac'}]}
        r=self.scan(vt)
        self.assertEqual(r['verdict'], 'Suspicious')

    def test_two_malicious_vendors_is_suspicious(self):
        vt={'found':True,'total':70,'malicious':2,'suspicious':0,'harmless':50,'undetected':18,'flagged_vendors':[{'engine':'EngineA','category':'malicious','result':'Trojan.A'},{'engine':'EngineB','category':'malicious','result':'Trojan.B'}]}
        r=self.scan(vt)
        self.assertEqual(r['verdict'], 'Suspicious')

    def test_archive_inner_payload_hash_lookup_catches_wrapped_malware(self):
        import zipfile
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            zpath = Path(d) / 'bundle.zip'
            inner_bytes = b'MZ_FAKE_PAYLOAD_BYTES_FOR_HASH_LOOKUP_TEST'
            inner_sha = hashlib.sha256(inner_bytes).hexdigest()
            with zipfile.ZipFile(zpath, 'w') as zf:
                zf.writestr('setup.exe', inner_bytes)

            async def fake_mb(sha):
                if sha == inner_sha:
                    return {'found': True, 'signature': 'RedLineStealer', 'tags': ['stealer']}
                return {'found': False}

            with patch.object(pipeline, 'query_virustotal', new=AsyncMock(return_value={'found': False})), \
                 patch.object(pipeline, 'query_malware_bazaar', side_effect=fake_mb), \
                 patch.object(pipeline, 'scan_with_clamav', return_value={'scanned': True, 'detected': False}), \
                 patch.object(pipeline, 'scan_with_yara', return_value={'scanned': True, 'detected': False, 'matches': []}):
                r = asyncio.run(pipeline.scan_file_pipeline(str(zpath), original_filename='bundle.zip'))
                self.assertEqual(r['verdict'], 'Malicious')
                self.assertGreaterEqual(r['threat_score'], 90)
                self.assertTrue(any('RedLineStealer' in t for t in r['detected_threats']))

    def test_archive_inner_suspicious_script_is_not_discarded(self):
        import zipfile
        with tempfile.TemporaryDirectory() as d:
            zpath = Path(d) / 'dropper.zip'
            ps_script = (
                b'powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass '
                b'-EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA\n'
                b'vssadmin delete shadows /all /quiet\n'
            )
            with zipfile.ZipFile(zpath, 'w') as zf:
                zf.writestr('install.ps1', ps_script)

            with patch.object(pipeline, 'query_virustotal', new=AsyncMock(return_value={'found': False})), \
                 patch.object(pipeline, 'query_malware_bazaar', new=AsyncMock(return_value={'found': False})), \
                 patch.object(pipeline, 'scan_with_clamav', return_value={'scanned': True, 'detected': False}):
                r = asyncio.run(pipeline.scan_file_pipeline(str(zpath), original_filename='dropper.zip'))
                self.assertIn(r['verdict'], ('Suspicious', 'Malicious'))
                self.assertGreaterEqual(r['threat_score'], 40)

if __name__=='__main__': unittest.main()
