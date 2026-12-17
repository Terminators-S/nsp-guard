"""Single-writer, coalesced Telegram transfer progress for GitHub Action scanners.

The scanner coroutine never waits for Telegram network I/O and the background
writer finishes before the final report, preventing stale progress overwrites.
"""
import asyncio
import html
import time


def render_progress(filename, current, total, speed_bytes_per_sec, elapsed, channels):
    total = max(0, int(total or 0))
    current = max(0, int(current or 0))
    if total:
        current = min(current, total)
    pct = min(100, int(current * 100 / total)) if total else 0
    blocks = min(10, pct // 10)
    bar = "■" * blocks + "░" * (10 - blocks)
    speed = (f"{speed_bytes_per_sec / 1048576:.1f} MB/s" if speed_bytes_per_sec >= 1048576
             else f"{speed_bytes_per_sec / 1024:.0f} KB/s")
    if not current:
        stage = "បានភ្ជាប់ · រង់ចាំទិន្នន័យ (Waiting for Telegram data)"
    elif total and current >= total:
        stage = "ទាញយកចប់ · ចាប់ផ្ដើមវិភាគក្នុង Sandbox (Download complete)"
    elif speed_bytes_per_sec < 1024 and elapsed >= 10:
        stage = "កំពុងពិនិត្យការតភ្ជាប់ឡើងវិញ... (Reconnecting)"
    else:
        stage = "កំពុងបញ្ជូនទិន្នន័យ (Streaming)..."
    return (
        f"🛡️ <b>NSP GUARD</b> · 📥 <b>កំពុងទទួលឯកសារ</b>\n"
        f"<code>{html.escape(str(filename)[:120])}</code>\n\n"
        f"<code>{bar}</code> <b>{pct}%</b>\n"
        f"{current / 1048576:.1f} / {total / 1048576:.1f} MB · ⚡ {speed} · {max(1,int(channels))}× · {int(elapsed)}s\n"
        f"<i>{stage}</i>"
    )


class TelegramTransferProgress:
    """Coalesce rapid transfer callbacks into a single ordered Telegram edit flow."""

    def __init__(self, edit_func, chat_id, message_id, filename, total=0, channels=1,
                 interval=3.5, heartbeat=12.0):
        self.edit_func = edit_func
        self.chat_id = chat_id
        self.message_id = message_id
        self.filename = filename
        self.total = max(0, int(total or 0))
        self.channels = channels
        self.interval = float(interval)
        self.heartbeat = float(heartbeat)
        self.current = 0
        self.started = time.monotonic()
        self._prev_time = self.started
        self._prev_bytes = 0
        self._last_success_at = 0.0
        self._last_success_bytes = -1
        self._stop = False
        self._task = None
        self.attempts = 0
        self.delivered = 0

    def update(self, current, total):
        # The callback runs on the same asyncio thread; no extra threads.
        self.current = max(self.current, int(current or 0))
        if total:
            self.total = max(self.total, int(total))

    def start(self):
        if self.message_id and self._task is None:
            self._task = asyncio.create_task(self._pump())
        return self

    async def _pump(self):
        while not self._stop:
            await asyncio.sleep(self.interval)
            if self._stop:
                break
            now = time.monotonic()
            if (self.current == self._last_success_bytes
                    and now - self._last_success_at < self.heartbeat):
                continue
            delta_time = max(0.01, now - self._prev_time)
            speed = max(0, self.current - self._prev_bytes) / delta_time
            text = render_progress(self.filename, self.current, self.total,
                                   speed, now - self.started, self.channels)
            self._prev_bytes = self.current
            self._prev_time = now
            self.attempts += 1
            try:
                # One ordered edit in flight, never 20+ daemon threads.
                delivered = await asyncio.to_thread(
                    self.edit_func, self.chat_id, self.message_id, text,
                    parse_mode="HTML", timeout=8)
            except Exception as exc:
                delivered = False
                print(f"[Progress] Telegram edit exception: {type(exc).__name__}", flush=True)
            if delivered:
                self._last_success_at = time.monotonic()
                self._last_success_bytes = self.current
                self.delivered += 1
            else:
                print("[Progress] Telegram edit rejected; retaining update for retry", flush=True)
            if self.attempts <= 3 or self.attempts % 5 == 0:
                percent = int(self.current * 100 / self.total) if self.total else 0
                print(f"[Progress] send_attempt={self.attempts} delivered={bool(delivered)} percent={percent}", flush=True)

    async def stop(self):
        self._stop = True
        if self._task is not None:
            await self._task
            self._task = None
