"""Regression for the 2026-11-13 miss: a never-seen Inno Setup trojan named
'Invitation letter from the Kingdom of CambodiaC.exe' was reported Clean
because ClamAV/YARA ran and found nothing. Offline; no sample is executed."""
import asyncio
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from scanner import pipeline, archive_extractor
from scanner.lure import analyze_filename_lure

VT_UNKNOWN = {'found': False}
VT_KNOWN_CLEAN = {'found': True, 'total': 70, 'malicious': 0, 'suspicious': 0,
                  'harmless': 0, 'undetected': 70, 'flagged_vendors': []}


def minimal_pe(overlay: bytes = b'') -> bytes:
    """Smallest PE32 image pefile will parse: one empty .text section."""
    dos = b'MZ' + b'\x00' * 58 + struct.pack('<I', 0x40)
    coff = struct.pack('<HHIIIHH', 0x14c, 1, 0, 0, 0, 0xE0, 0x0102)
    opt = struct.pack('<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII',
                      0x10b, 0, 0, 0x200, 0, 0, 0x1000, 0x1000, 0x1000,
                      0x400000, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0,
                      0x2000, 0x200, 0, 2, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b'\x00' * (16 * 8)
    sect = b'.text\x00\x00\x00' + struct.pack('<IIIIIIHHI', 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    head = dos + b'PE\x00\x00' + coff + opt + sect
    head += b'\x00' * (0x200 - len(head))
    return head + b'\x90' * 0x200 + overlay


class Base(unittest.TestCase):
    def scan(self, data: bytes, name: str, vt, mb=None, clam=None, extract=None):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / ('sample' + Path(name).suffix.lower())
            f.write_bytes(data)
            patches = [
                patch.object(pipeline, 'query_virustotal', new=AsyncMock(return_value=vt)),
                patch.object(pipeline, 'query_malware_bazaar', new=AsyncMock(return_value=mb or {'found': False})),
                patch.object(pipeline, 'scan_with_clamav', return_value=clam or {'scanned': True, 'detected': False, 'virus_name': None}),
                patch.object(pipeline, 'scan_with_yara', return_value={'scanned': True, 'detected': False, 'matches': []}),
            ]
            if extract is not None:
                patches.append(patch.object(pipeline, 'extract_installer', side_effect=extract))
            for p in patches:
                p.start()
            try:
                return asyncio.run(pipeline.scan_file_pipeline(str(f), name))
            finally:
                for p in patches:
                    p.stop()


class NeverSeenProgramTests(Base):
    def test_unknown_exe_with_clean_local_engines_is_not_clean(self):
        r = self.scan(minimal_pe(), 'tool.exe', VT_UNKNOWN)
        self.assertEqual(r['verdict'], 'Unverified')
        self.assertEqual(r['scan_coverage']['reputation'], 'unknown')
        self.assertTrue(any('never' in f.lower() for f in r['heuristic_findings']))

    def test_reputation_outage_exe_is_not_clean(self):
        r = self.scan(minimal_pe(), 'tool.exe', None)
        self.assertEqual(r['verdict'], 'Unverified')
        self.assertEqual(r['scan_coverage']['reputation'], 'unavailable')

    def test_known_clean_exe_stays_clean(self):
        r = self.scan(minimal_pe(), 'tool.exe', VT_KNOWN_CLEAN)
        self.assertEqual(r['verdict'], 'Clean')
        self.assertEqual(r['scan_coverage']['reputation'], 'known')

    def test_unknown_script_is_not_clean(self):
        r = self.scan(b'@echo off\r\necho hello\r\n', 'run.bat', VT_UNKNOWN)
        self.assertEqual(r['verdict'], 'Unverified')

    def test_unknown_plain_document_stays_clean(self):
        r = self.scan(b'meeting notes, nothing executable here', 'notes.txt', VT_UNKNOWN)
        self.assertEqual(r['verdict'], 'Clean')

    def test_the_missed_file_is_flagged(self):
        r = self.scan(minimal_pe(), 'Invitation letter from the Kingdom of CambodiaC.exe', VT_UNKNOWN)
        self.assertEqual(r['verdict'], 'Suspicious')
        self.assertGreaterEqual(r['threat_score'], 35)
        self.assertTrue(any('document' in f.lower() for f in r['heuristic_findings']))
        self.assertIsNotNone(r['explanation'])

    def test_lure_name_alone_never_reaches_malicious(self):
        r = self.scan(minimal_pe(), 'invoice.pdf' + ' ' * 40 + '.exe', VT_UNKNOWN)
        self.assertEqual(r['verdict'], 'Suspicious')

    def test_lure_name_on_reputable_program_is_not_escalated(self):
        r = self.scan(minimal_pe(), 'Report Generator.exe', VT_KNOWN_CLEAN)
        self.assertEqual(r['verdict'], 'Clean')

    def test_executable_disguised_with_media_extension(self):
        r = self.scan(minimal_pe(), 'holiday photo.jpg', VT_UNKNOWN)
        self.assertEqual(r['verdict'], 'Suspicious')


class BehaviourOnlyEvidenceTests(Base):
    """Official 7-Zip and Inno Setup installers were reported Malicious from
    one sandbox verdict while 0 of 70 antivirus engines flagged them."""
    def vt(self, age_days, **extra):
        import time
        base = dict(VT_KNOWN_CLEAN, behaviour_score=90,
                    behaviour_findings=['VT Sandbox (Yomi Hunter): MALWARE', 'VT Crowdsourced YARA: SUSP_XORed_URL_In_EXE'],
                    first_seen=time.time() - age_days * 86400)
        base.update(extra)
        return base

    def test_established_file_with_zero_detections_is_clean(self):
        self.assertEqual(self.scan(minimal_pe(), '7z2408-x64.exe', self.vt(400))['verdict'], 'Clean')

    def test_new_file_with_only_sandbox_hints_is_suspicious_not_malicious(self):
        self.assertEqual(self.scan(minimal_pe(), 'tool.exe', self.vt(1))['verdict'], 'Suspicious')

    def test_sandbox_hints_still_count_when_engines_agree(self):
        vt = self.vt(400, malicious=4, undetected=66, flagged_vendors=[
            {'engine': e, 'category': 'malicious', 'result': 'Trojan.X'} for e in ('Kaspersky', 'ESET-NOD32', 'Avast', 'Google')])
        r = self.scan(minimal_pe(), 'tool.exe', vt)
        self.assertEqual(r['verdict'], 'Malicious')
        self.assertTrue(any('Yomi' in t for t in r['detected_threats']))


class SandboxToolingTests(unittest.TestCase):
    def test_sandbox_provides_bin_sh_for_7z_wrapper(self):
        import isolated_scan
        from unittest.mock import MagicMock
        with tempfile.NamedTemporaryFile(suffix='.7z') as f:
            f.write(b'x'); f.flush()
            done = MagicMock(returncode=0, stdout='{"verdict": "Clean"}', stderr='')
            with patch.object(isolated_scan, 'sandbox_available', return_value=True), \
                 patch.object(isolated_scan.subprocess, 'run', return_value=done) as run:
                isolated_scan.scan_file_isolated(f.name, 'a.7z')
        cmd = run.call_args[0][0]
        i = cmd.index('/bin')
        self.assertEqual(cmd[i - 2:i + 1], ['--symlink', 'usr/bin', '/bin'])


class LureNameTests(unittest.TestCase):
    def test_document_words_on_executable(self):
        r = analyze_filename_lure('Invitation letter from the Kingdom of CambodiaC.exe', True)
        self.assertGreaterEqual(r['score'], 35)

    def test_double_extension(self):
        self.assertGreaterEqual(analyze_filename_lure('salary_list.xlsx.scr', True)['score'], 40)

    def test_right_to_left_override(self):
        self.assertGreaterEqual(analyze_filename_lure('photo‮gpj.exe', True)['score'], 40)

    def test_khmer_document_word(self):
        self.assertGreaterEqual(analyze_filename_lure('លិខិតអញ្ជើញ.exe', True)['score'], 35)

    def test_ordinary_program_name_is_not_a_lure(self):
        self.assertEqual(analyze_filename_lure('vlc-3.0.21-win64.exe', True)['score'], 0)
        self.assertEqual(analyze_filename_lure('setup.exe', True)['score'], 0)

    def test_real_documents_are_not_lures(self):
        self.assertEqual(analyze_filename_lure('Invitation letter.pdf', False)['score'], 0)


class InstallerTests(Base):
    INNO = minimal_pe(b'zlb\x1a' + b'Inno Setup Setup Data (6.1.0) (u)' + b'\x00' * 64)

    def test_detects_inno_setup_and_nsis_and_sfx(self):
        cases = {
            'inno': self.INNO,
            'nsis': minimal_pe(b'\x00' * 4 + b'\xef\xbe\xad\xdeNullsoftInst' + b'\x00' * 32),
            'sfx': minimal_pe(b"7z\xbc\xaf\x27\x1c" + b'\x00' * 64),
        }
        with tempfile.TemporaryDirectory() as d:
            for kind, data in cases.items():
                f = Path(d) / (kind + '.exe')
                f.write_bytes(data)
                self.assertEqual(archive_extractor.detect_installer(str(f)), kind)
            plain = Path(d) / 'plain.exe'
            plain.write_bytes(minimal_pe())
            self.assertIsNone(archive_extractor.detect_installer(str(plain)))
            text = Path(d) / 'a.txt'
            text.write_text('MZ is not enough')
            self.assertIsNone(archive_extractor.detect_installer(str(text)))

    def test_payload_inside_installer_is_scanned(self):
        made = {}

        def fake_extract(path, kind, deadline=None):
            out = tempfile.mkdtemp(prefix='nsp_extract_')
            payload = Path(out) / 'app' / 'payload.dll'
            payload.parent.mkdir()
            payload.write_bytes(minimal_pe())
            made['payload'] = str(payload)
            return True, [str(payload)], None, out

        def clam(path):
            hit = path == made.get('payload')
            return {'scanned': True, 'detected': hit, 'virus_name': 'Win.Dropper.SilverFox-1' if hit else None}

        with patch.object(pipeline, 'scan_with_clamav', side_effect=clam):
            with tempfile.TemporaryDirectory() as d:
                f = Path(d) / 'sample.exe'
                f.write_bytes(self.INNO)
                with patch.object(pipeline, 'query_virustotal', new=AsyncMock(return_value=VT_UNKNOWN)), \
                     patch.object(pipeline, 'query_malware_bazaar', new=AsyncMock(return_value={'found': False})), \
                     patch.object(pipeline, 'scan_with_yara', return_value={'scanned': True, 'detected': False, 'matches': []}), \
                     patch.object(pipeline, 'extract_installer', side_effect=fake_extract):
                    r = asyncio.run(pipeline.scan_file_pipeline(str(f), 'setup.exe'))
        self.assertEqual(r['verdict'], 'Malicious')
        self.assertTrue(any('payload.dll' in t and 'SilverFox' in t for t in r['detected_threats']))
        self.assertEqual(r['scan_coverage']['installer'], 'inno')

    def test_installer_that_cannot_be_unpacked_is_unverified_even_if_known(self):
        def failed(path, kind, deadline=None):
            return False, [], 'Installer could not be unpacked', None
        r = self.scan(self.INNO, 'setup.exe', VT_KNOWN_CLEAN, extract=failed)
        self.assertEqual(r['verdict'], 'Unverified')
        self.assertFalse(r['scan_coverage']['archive_complete'])


class ThreatIntelAvailabilityTests(unittest.TestCase):
    def test_malwarebazaar_rejection_is_reported_unavailable(self):
        from scanner import threat_intel

        class Resp:
            status = 401
            async def json(self): return {'error': 'Unauthorized'}
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False

        class Session:
            def post(self, *a, **k): return Resp()
            async def __aenter__(self): return self
            async def __aexit__(self, *a): return False

        with patch.object(threat_intel.aiohttp, 'ClientSession', return_value=Session()):
            r = asyncio.run(threat_intel.query_malware_bazaar('a' * 64))
        self.assertFalse(r['found'])
        self.assertFalse(r['available'])


if __name__ == '__main__':
    unittest.main()
