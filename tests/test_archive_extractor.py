"""Tests for robust archive extraction and priority payload parsing."""
import os
import zipfile
import tempfile
import unittest
import shutil
import subprocess

from scanner.archive_extractor import extract_archive, is_archive_file, extract_candidate_passwords


class ArchiveExtractorTests(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_archive_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_priority_target_extraction(self):
        """Simulate an APK with bytecode, native libs, manifest, and bulk assets."""
        apk_path = os.path.join(self.test_dir, "test_app.apk")
        with zipfile.ZipFile(apk_path, "w") as zf:
            # High-priority security targets
            zf.writestr("AndroidManifest.xml", b"<manifest package='com.test.app'></manifest>")
            zf.writestr("classes.dex", b"DEX_BYTECODE_SAMPLE_MOCK")
            zf.writestr("lib/arm64-v8a/libnative.so", b"ELF_SO_MOCK_PAYLOAD")
            # 40 bulk non-executable asset files (e.g. photos/video clips/fonts)
            for i in range(40):
                zf.writestr(f"assets/filter_{i}.dat", b"ASSET_DATA_MOCK" * 100)

        self.assertTrue(is_archive_file(apk_path))
        succ, extracted, pwd, extract_dir = extract_archive(apk_path)
        self.assertTrue(succ)
        self.assertIsNotNone(extract_dir)

        try:
            extracted_basenames = [os.path.basename(p) for p in extracted]
            # Ensure priority targets were extracted
            self.assertIn("classes.dex", extracted_basenames)
            self.assertIn("libnative.so", extracted_basenames)
            self.assertIn("AndroidManifest.xml", extracted_basenames)
        finally:
            if extract_dir:
                shutil.rmtree(extract_dir, ignore_errors=True)

    def test_bomb_ratio_skipped(self):
        """A single entry with extreme compression ratio is skipped without failing the rest."""
        zip_path = os.path.join(self.test_dir, "bomb_mixed.zip")
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("harmless.bat", b"echo hello")
            # Compress 60 MB of zeros which will deflate to < 100 KB (ratio > 600x)
            zf.writestr("bomb.bin", b"\x00" * (60 * 1024 * 1024))

        succ, extracted, pwd, extract_dir = extract_archive(zip_path)
        self.assertTrue(succ)
        try:
            extracted_basenames = [os.path.basename(p) for p in extracted]
            self.assertIn("harmless.bat", extracted_basenames)
            # bomb.bin should have been skipped due to extreme ratio
            self.assertNotIn("bomb.bin", extracted_basenames)
        finally:
            if extract_dir:
                shutil.rmtree(extract_dir, ignore_errors=True)

    def test_extract_candidate_passwords(self):
        """Extract candidate passwords from various text formats including Khmer and code blocks."""
        caption1 = "📺[WeTV Downloader v.1.0.0](https://wetv.vip/en)\n🗝Password rar: `Professor`\n💖👇MMO Tools"
        self.assertEqual(extract_candidate_passwords(caption1), ["Professor"])

        caption2 = "Pass: infected and enjoy"
        self.assertEqual(extract_candidate_passwords(caption2), ["infected"])

        caption3 = "ពាក្យសម្ងាត់: 2026"
        self.assertEqual(extract_candidate_passwords(caption3), ["2026"])

        caption4 = "Check archive. Password is: SuperSecretKey"
        self.assertEqual(extract_candidate_passwords(caption4), ["SuperSecretKey"])

    def test_7z_encrypted_headers_decryption(self):
        """Archives with encrypted headers (-mhe=on in 7z, -hp in RAR) unlock via candidate passwords."""
        has_7z = shutil.which("7z") or os.path.exists("/usr/bin/7z")
        if not has_7z:
            self.skipTest("7z CLI not installed")

        src_file = os.path.join(self.test_dir, "secret_payload.exe")
        with open(src_file, "wb") as f:
            f.write(b"MZ" + b"\x90" * 200)

        arc_path = os.path.join(self.test_dir, "locked_headers.7z")
        subprocess.run(
            ["7z", "a", "-pProfessor", "-mhe=on", arc_path, src_file],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        # Test extraction using candidate password list containing "Professor"
        succ, extracted, pwd_used, extract_dir = extract_archive(
            arc_path,
            candidate_passwords=["random_pass", "Professor"]
        )
        self.assertTrue(succ)
        self.assertEqual(pwd_used, "Professor")
        try:
            extracted_basenames = [os.path.basename(p) for p in extracted]
            self.assertIn("secret_payload.exe", extracted_basenames)
        finally:
            if extract_dir:
                shutil.rmtree(extract_dir, ignore_errors=True)

    def test_7z_encrypted_headers_failure_on_wrong_password(self):
        """Archives with encrypted headers return password-protected error when unknown."""
        has_7z = shutil.which("7z") or os.path.exists("/usr/bin/7z")
        if not has_7z:
            self.skipTest("7z CLI not installed")

        src_file = os.path.join(self.test_dir, "secret_file.txt")
        with open(src_file, "wb") as f:
            f.write(b"TOP_SECRET_DATA")

        arc_path = os.path.join(self.test_dir, "unknown_locked.7z")
        subprocess.run(
            ["7z", "a", "-pUnkP@ssw0rd999XYZ", "-mhe=on", arc_path, src_file],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        succ, extracted, pwd_used, extract_dir = extract_archive(
            arc_path,
            candidate_passwords=["wrong1", "wrong2"]
        )
        self.assertFalse(succ)
        self.assertEqual(extracted, [])
        self.assertIn("password-protected", str(pwd_used).lower())
        self.assertIsNone(extract_dir)

    def test_apk_with_fake_encrypted_decoy_entry(self):
        """Modded APKs setting a fake ZIP encryption bit on a decoy entry still unpack core DEX/manifest."""
        apk_path = os.path.join(self.test_dir, "modded_apkdone.apk")
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"<manifest package='com.mod.app'></manifest>")
            zf.writestr("classes.dex", b"DEX_MODDED_BYTECODE")
            zf.writestr("res/decoy.bin", b"DECOY_DATA")

        # Flip the ZIP general-purpose encryption bit (0x0001) on res/decoy.bin in central & local headers
        raw = bytearray(open(apk_path, "rb").read())
        idx = raw.find(b"res/decoy.bin")
        self.assertGreater(idx, 30)
        # Local file header starts 30 bytes before filename; flag_bits is at offset +6
        raw[idx - 30 + 6] |= 0x01
        # Central directory header for res/decoy.bin starts 46 bytes before second occurrence
        cidx = raw.find(b"res/decoy.bin", idx + 1)
        self.assertGreater(cidx, 46)
        raw[cidx - 46 + 8] |= 0x01
        with open(apk_path, "wb") as f:
            f.write(raw)

        succ, extracted, pwd, extract_dir = extract_archive(apk_path)
        self.assertTrue(succ, f"Modded APK with decoy fake-encrypted entry should still unpack (err={pwd})")
        try:
            names = [os.path.basename(p) for p in extracted]
            self.assertIn("AndroidManifest.xml", names)
            self.assertIn("classes.dex", names)
        finally:
            if extract_dir:
                shutil.rmtree(extract_dir, ignore_errors=True)

    def test_disguised_z_rar5_triage_and_lure_detection(self):
        from scanner.archive_extractor import is_archive_file
        from scanner.triage import classify_file
        from scanner.lure import analyze_filename_lure

        # Minimal RAR5 magic saved with .z extension
        z_path = os.path.join(self.test_dir, "បទប្បញ្ញត្តិសុវត្ថិភាពសាលារៀនសម្រាប់សិស្ស_pdf.z")
        with open(z_path, "wb") as f:
            f.write(b"Rar!\x1a\x07\x01\x00" + b"\x00" * 32)

        self.assertTrue(is_archive_file(z_path), ".z with RAR5 magic must be recognized as archive")
        triage = classify_file(z_path, os.path.basename(z_path))
        self.assertEqual(triage["magic_kind"], "rar")
        self.assertTrue(triage["disguised"], "RAR5 masquerading as .z must be flagged as disguised")

        lure_inner = analyze_filename_lure("បទប្បញ្ញត្តិសុវត្ថិភាពសាលារៀនសម្រាប់សិស្ស_pdf.exe", True)
        self.assertTrue(lure_inner["is_lure"])
        self.assertGreaterEqual(lure_inner["score"], 45)

        lure_outer = analyze_filename_lure("បទប្បញ្ញត្តិសុវត្ថិភាពសាលារៀនសម្រាប់សិស្ស_pdf.z", True)
        self.assertTrue(lure_outer["is_lure"])
        self.assertGreaterEqual(lure_outer["score"], 45)


if __name__ == "__main__":
    unittest.main()
