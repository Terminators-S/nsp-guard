import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import scan_cli


class _CallbackHandler(BaseHTTPRequestHandler):
    attempts = 0
    payloads = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        type(self).attempts += 1
        type(self).payloads.append(json.loads(body))
        # Fail the first attempt so the retry path is exercised.
        self.send_response(500 if type(self).attempts == 1 else 200)
        self.end_headers()

    def log_message(self, *args):
        pass


class CloudCallbackTests(unittest.TestCase):
    def setUp(self):
        _CallbackHandler.attempts = 0
        _CallbackHandler.payloads = []
        self.server = HTTPServer(("127.0.0.1", 0), _CallbackHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.old_url = scan_cli.CLOUD_CALLBACK_URL
        scan_cli.CLOUD_CALLBACK_URL = f"http://127.0.0.1:{self.server.server_port}/api/cloud_callback"

    def tearDown(self):
        scan_cli.CLOUD_CALLBACK_URL = self.old_url
        self.server.shutdown()
        self.server.server_close()

    def test_retries_and_resolves_unverified_failure(self):
        ok = asyncio.run(scan_cli.notify_cloud_backend(
            scan_id="grp_test_1",
            file_id="file-1",
            file_name="broken.zip",
            chat_id="-100123",
            message_id="10",
            status_msg_id="11",
            verdict="Unverified",
            threat_label="Download failed",
        ))
        self.assertTrue(ok)
        self.assertEqual(_CallbackHandler.attempts, 2)
        payload = _CallbackHandler.payloads[-1]
        self.assertEqual(payload["scan_id"], "grp_test_1")
        self.assertEqual(payload["verdict"], "Unverified")
        self.assertEqual(payload["threat_label"], "Download failed")
        self.assertEqual(payload["chat_id"], "-100123")
        self.assertEqual(payload["status_msg_id"], "11")

    def test_management_mode_builds_same_payload(self):
        captured = {}

        def fake_run(payload):
            captured.update(payload)
            return True

        old_run = scan_cli._run_cloud_callback_sync
        old_token = scan_cli.TGCLOUD_TOKEN
        scan_cli._run_cloud_callback_sync = fake_run
        scan_cli.TGCLOUD_TOKEN = "app1:test"
        scan_cli.CLOUD_CALLBACK_URL = ""
        try:
            ok = asyncio.run(scan_cli.notify_cloud_backend(
                scan_id="batch_test_1",
                file_id="file-2",
                file_name="large.bin",
                chat_id="123456789",
                message_id="20",
                status_msg_id="21",
                verdict="Clean",
                threat_score=0,
                threat_label="",
                malicious_count=0,
                total_vendors=70,
                report="<b>detailed report</b>",
            ))
        finally:
            scan_cli._run_cloud_callback_sync = old_run
            scan_cli.TGCLOUD_TOKEN = old_token
        self.assertTrue(ok)
        self.assertEqual(captured["scan_id"], "batch_test_1")
        self.assertEqual(captured["verdict"], "Clean")
        self.assertEqual(captured["chat_id"], "123456789")
        self.assertEqual(captured["total_vendors"], 70)
        self.assertEqual(captured["report"], "<b>detailed report</b>")


if __name__ == "__main__":
    unittest.main()
