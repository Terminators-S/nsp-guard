"""Tests for reliable, rate-limited Telegram scan progress updates."""
import asyncio
import html
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from progress_reporting import TelegramTransferProgress, render_progress
from scan_cli import parallel_download_document


class FormattingTests(unittest.TestCase):
    def test_progress_includes_real_percent_and_size(self):
        text=render_progress("test.apk", 25 * 1048576, 100 * 1048576, 5 * 1048576, 5, 20)
        self.assertIn("25%",text)
        self.assertIn("25.0 / 100.0 MB",text)
        self.assertIn("5.0 MB/s",text)
        self.assertIn("■■░░░░░░░░",text)

    def test_user_supplied_filename_is_escaped(self):
        text=render_progress('<b>foo & bar</b>.apk', 1024, 2048, 512, 15, 3)
        self.assertIn("&lt;b&gt;foo &amp; bar&lt;/b&gt;.apk",text)
        self.assertNotIn("<b>foo & bar</b>",text)

    def test_stalled_state_does_not_invent_transferred_bytes(self):
        text=render_progress('test', 0, 2 * 1048576, 0, 30, 20)
        self.assertIn("0%",text)
        self.assertTrue("Waiting for Telegram data" in text or "រង់ចាំទិន្នន័យ" in text)

    def test_unknown_total_does_not_invent_percent(self):
        text=render_progress('test', 10000, 0, 100, 3, 2)
        self.assertIn("0%",text)


class LiveProgressTests(unittest.IsolatedAsyncioTestCase):
    async def test_single_writer_coalesces_updates(self):
        calls=[]
        active=0
        peak=0
        lock=threading.Lock()
        def editor(chat_id,message_id,text,parse_mode,timeout):
            nonlocal active,peak
            with lock:
                active+=1;peak=max(peak,active)
            time.sleep(.02)
            calls.append((text,parse_mode))
            with lock:
                active-=1
            return True
        reporter=TelegramTransferProgress(editor,'42','55','file<script>.bin',
                                          total=100,channels=4,interval=.008,heartbeat=.025).start()
        for value in range(0,101,10):
            reporter.update(value,100)
            await asyncio.sleep(.006)
        await asyncio.sleep(.055)
        await reporter.stop()
        count=len(calls)
        await asyncio.sleep(.03)
        self.assertEqual(len(calls),count,"no progress edit after shutdown")
        self.assertGreaterEqual(count,2)
        self.assertEqual(peak,1,"must never send concurrent edits")
        self.assertTrue(all(mode=="HTML" for _,mode in calls))
        self.assertIn("100%",calls[-1][0])
        self.assertIn("&lt;script&gt;",calls[-1][0])
        self.assertEqual(reporter.delivered,count)

    async def test_rejected_edits_are_retried_with_heartbeat(self):
        calls=[]
        def editor(_chat,_mid,text,parse_mode,timeout):
            calls.append(text)
            return len(calls)>1
        reporter=TelegramTransferProgress(editor,'42','55','file.txt',
                          total=100,interval=.008,heartbeat=.02).start()
        reporter.update(31,100)
        await asyncio.sleep(.12)
        await reporter.stop()
        self.assertGreaterEqual(len(calls),2)
        self.assertGreaterEqual(reporter.delivered,1)

    async def test_missing_message_never_sends_edits(self):
        calls=[]
        reporter=TelegramTransferProgress(lambda *a,**kw: calls.append(a),'42',None,'file',
                             total=100,interval=.005).start()
        reporter.update(100,100)
        await asyncio.sleep(.03)
        await reporter.stop()
        self.assertFalse(calls)


class ParallelDownloadTests(unittest.IsolatedAsyncioTestCase):
    async def test_short_chunk_is_retried_and_all_bytes_accounted_for(self):
        # A preallocated file has a correct length even if some blocks are zeros.
        # Require successful GetFileRequest chunk counts, not just os.path.getsize.
        payload=bytes([n%253 for n in range(1048576+17)])
        part_size=512*1024
        attempts={}
        progress=[]
        class FakeRequest:
            def __init__(self,location,offset,limit):
                self.offset=offset
                self.limit=limit
        class FakeClient:
            session=SimpleNamespace(dc_id=1)
            _sender=object()
            async def _call(self,sender,req):
                attempts[req.offset]=attempts.get(req.offset,0)+1
                remaining=payload[req.offset:req.offset+req.limit]
                if req.offset==0 and attempts[0]==1:
                    return SimpleNamespace(bytes=remaining[:100])
                return SimpleNamespace(bytes=remaining)
        with tempfile.TemporaryDirectory() as directory:
            target=str(Path(directory)/'safe.bin')
            with patch('telethon.utils.get_input_location',return_value=(1,'loc')),patch('telethon.tl.functions.upload.GetFileRequest',FakeRequest):
                ok=await parallel_download_document(FakeClient(),
                    SimpleNamespace(size=len(payload)), target, progress_cb=lambda a,b:progress.append((a,b)), max_workers=3)
            self.assertTrue(ok)
            self.assertEqual(Path(target).read_bytes(),payload)
            self.assertEqual(attempts[0],2)
            self.assertEqual(progress[-1][0],len(payload))


if __name__=="__main__":
    unittest.main()
