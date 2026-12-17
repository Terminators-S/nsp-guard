#!/usr/bin/env python3
import os
import sys
import time
import math
import asyncio
import urllib.request
import urllib.parse
import json
import traceback
import datetime
import html
import urllib.error

from scanner.pipeline import scan_file_pipeline
from scanner.archive_extractor import extract_candidate_passwords
from progress_reporting import TelegramTransferProgress
from community_guard import decide as decide_community_file_action
from report_ui import render as render_scan_result

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_API_ID = os.getenv("TELEGRAM_API_ID", "").strip()
TELEGRAM_API_HASH = os.getenv("TELEGRAM_API_HASH", "").strip()

def send_telegram_message(chat_id: str, text: str, parse_mode: str = "HTML", reply_markup: dict = None, reply_to_message_id: str = None, message_thread_id: str = None) -> bool:
    if not TELEGRAM_BOT_TOKEN or not chat_id:
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": parse_mode
    }
    if reply_markup:
        data["reply_markup"] = reply_markup
    if reply_to_message_id:
        try:
            data["reply_to_message_id"] = int(reply_to_message_id)
        except Exception:
            pass
    if message_thread_id:
        try:
            data["message_thread_id"] = int(message_thread_id)
        except Exception:
            pass
    payload = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10):
            return True
    except Exception as e:
        print(f"[Telegram] Failed to send message: {e}")
        return False


CLOUD_CALLBACK_URL = os.getenv("CLOUD_CALLBACK_URL", "").strip()
CLOUD_CALLBACK_SECRET = os.getenv("CLOUD_CALLBACK_SECRET", "").strip()


async def _post_http_callback(payload: dict) -> bool:
    """Optional HTTP relay mode, kept for local tests and custom relays."""
    body = json.dumps(payload).encode("utf-8")
    for attempt in range(1, 4):
        try:
            req = urllib.request.Request(
                CLOUD_CALLBACK_URL,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                print(f"[Callback] Backend notified ({payload.get('verdict')}) HTTP {resp.status}")
                return True
        except Exception as exc:
            print(f"[Callback Warning] attempt {attempt}/3 failed: {exc}")
            if attempt < 3:
                await asyncio.sleep(1.5 * attempt)
    return False


TGCLOUD_TOKEN = os.getenv("TGCLOUD_TOKEN", "").strip()
_tgcloud_sources = None


def _run_cloud_callback_sync(payload: dict) -> bool:
    """Run the deployed cloud_callback endpoint through the tgcloud manage API.

    The public /api endpoint is Mini-App-only (verified init data), so the
    GitHub runner cannot POST to it. The manage API is authenticated with the
    app token and runs the exact deployed endpoint code with the deployed DB
    and Bot API, which keeps one implementation of the batch update.
    """
    global _tgcloud_sources
    if not TGCLOUD_TOKEN or ":" not in TGCLOUD_TOKEN:
        print("[Callback Warning] TGCLOUD_TOKEN is not configured")
        return False
    app_id = TGCLOUD_TOKEN.split(":", 1)[0]
    base = f"https://cloud.telegram.org/{app_id}/manage"
    headers = {
        "Authorization": f"Bearer {TGCLOUD_TOKEN}",
        "Content-Type": "application/json",
    }
    for attempt in range(1, 4):
        try:
            if _tgcloud_sources is None:
                req = urllib.request.Request(f"{base}/get", headers=headers, method="GET")
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                _tgcloud_sources = (data.get("result") or {}).get("canonical_modules") or {}
                if not _tgcloud_sources:
                    print("[Callback Warning] tgcloud returned no deployed sources")
                    return False
            body = json.dumps({
                "module": "endpoints/cloud_callback",
                "sources": _tgcloud_sources,
                "args": payload,
                "ctx": {},
            }).encode("utf-8")
            req = urllib.request.Request(f"{base}/run", data=body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=25) as resp:
                result = json.loads(resp.read().decode("utf-8"))
            inner = ((result.get("result") or {}).get("result") or {})
            if result.get("ok") and inner.get("ok", True):
                print(f"[Callback] Backend notified ({payload.get('verdict')}) via tgcloud run")
                return True
            print(f"[Callback Warning] tgcloud run rejected the callback: {str(result)[:200]}")
        except Exception as exc:
            print(f"[Callback Warning] tgcloud callback attempt {attempt}/3 failed: {exc}")
            if attempt < 3:
                time.sleep(1.5 * attempt)
    return False


async def notify_cloud_backend(*, scan_id, file_id, file_name, chat_id, message_id=None,
                               status_msg_id=None, verdict="Unverified", threat_score=0,
                               threat_label="", malicious_count=0, total_vendors=0,
                               sha256="", report="") -> bool:
    """Resolve the pending batch item even when the download or scan fails.

    Without this, a failed cloud scan left the group/private summary stuck on
    "Scanning" forever because the callback was only sent on success.
    """
    if not scan_id:
        return False
    payload = {
        "secret": CLOUD_CALLBACK_SECRET,
        "scan_id": scan_id,
        "file_id": file_id or "",
        "file_unique_id": os.getenv("FILE_UNIQUE_ID", "").strip(),
        "sha256": sha256 or "",
        "file_name": file_name or "file.bin",
        "chat_id": str(chat_id or ""),
        "chat_title": os.getenv("CHAT_TITLE", "").strip(),
        "message_id": message_id or "",
        "status_msg_id": status_msg_id or "",
        "sender_id": os.getenv("SENDER_ID", "").strip(),
        "sender_name": os.getenv("SENDER_NAME", "").strip(),
        "verdict": verdict,
        "threat_score": int(threat_score or 0),
        "threat_label": threat_label or "",
        "malicious_count": int(malicious_count or 0),
        "total_vendors": int(total_vendors or 0),
        "report": report or "",
    }
    if CLOUD_CALLBACK_URL:
        return await _post_http_callback(payload)
    if TGCLOUD_TOKEN:
        return await asyncio.to_thread(_run_cloud_callback_sync, payload)
    print("[Callback Warning] neither CLOUD_CALLBACK_URL nor TGCLOUD_TOKEN is configured")
    return False


def react_telegram_message(chat_id: str, message_id: str, emoji: str = "👌") -> bool:
    if not TELEGRAM_BOT_TOKEN or not chat_id or not message_id:
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/setMessageReaction"
    try:
        mid = int(message_id)
    except Exception:
        return False
    payload = {
        "chat_id": chat_id,
        "message_id": mid,
        "reaction": ([{"type": "emoji", "emoji": emoji}] if emoji else [])
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            res = json.load(resp)
            return bool(res.get("ok"))
    except Exception as e:
        print(f"[Telegram Reaction Error] {e}")
        return False

def edit_telegram_message(chat_id: str, message_id: str, text: str, parse_mode: str = "HTML", reply_markup: dict = None, timeout: int = 4) -> bool:
    if not TELEGRAM_BOT_TOKEN or not chat_id or not message_id:
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/editMessageText"
    data = {
        "chat_id": chat_id,
        "message_id": int(message_id),
        "text": text,
        "parse_mode": parse_mode
    }
    if reply_markup:
        data["reply_markup"] = reply_markup
    payload = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout):
            return True
    except urllib.error.HTTPError as exc:
        if exc.code == 400:
            try:
                description = json.loads(exc.read(512)).get('description', '').lower()
                if 'message is not modified' in description:
                    return True
                reason = 'invalid formatting' if 'parse entities' in description else 'request rejected'
            except (ValueError, OSError):
                reason = 'request rejected'
            print(f'[Telegram progress] Update rejected HTTP 400: {reason}', flush=True)
        elif exc.code == 429:
            print('[Telegram progress] Rate limited HTTP 429; next update will retry', flush=True)
        else:
            print(f'[Telegram progress] Update failed HTTP {exc.code}', flush=True)
        return False
    except (OSError, ValueError) as exc:
        print(f'[Telegram progress] Network/update failure: {type(exc).__name__}', flush=True)
        return False

def delete_telegram_message(chat_id: str, message_id: str) -> bool:
    if not TELEGRAM_BOT_TOKEN or not chat_id or not message_id:
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/deleteMessage"
    data = {"chat_id": chat_id, "message_id": int(message_id)}
    req = urllib.request.Request(url, data=json.dumps(data).encode("utf-8"), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5):
            return True
    except Exception:
        return False

def restrict_telegram_chat_member(chat_id: str, user_id: str, until_seconds: int = 86400) -> bool:
    """Restricts a malicious sender in a group (auto-mute for 24h)."""
    if not TELEGRAM_BOT_TOKEN or not chat_id or not user_id:
        return False
    if not str(chat_id).startswith("-"):
        return False
    admin_id = os.getenv("ADMIN_CHAT_ID", "").strip()
    if admin_id and str(user_id).strip() == admin_id:
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/restrictChatMember"
    payload = {
        "chat_id": chat_id,
        "user_id": int(user_id),
        "permissions": {
            "can_send_messages": False,
            "can_send_audios": False,
            "can_send_documents": False,
            "can_send_photos": False,
            "can_send_videos": False,
            "can_send_video_notes": False,
            "can_send_voice_notes": False,
            "can_send_polls": False,
            "can_send_other_messages": False,
            "can_add_web_page_previews": False,
            "can_change_info": False,
            "can_invite_users": False,
            "can_pin_messages": False
        },
        "until_date": int(datetime.datetime.now().timestamp() + until_seconds)
    }
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.load(resp)
            return bool(data.get("ok"))
    except Exception as e:
        print(f"[Group Auto-Mute Error] {e}")
        return False

def alert_admin_incident(chat_title: str, chat_id: str, sender_name: str, sender_id: str, item_type: str, item_name: str, threat_label: str, threat_score: int, details: str = "", muted: bool = False, removed: bool = False):
    admin_id = os.getenv("ADMIN_CHAT_ID", "").strip()
    if not admin_id or not TELEGRAM_BOT_TOKEN:
        return
    status_text = "Malicious content removed." if removed else "Removal pending administrative review."
    mute_text = "\n▸ <b>Sender Status:</b> Automatically restricted (24h mute)" if muted else ""
    hash_line = f"\n▸ <b>SHA-256:</b>\n<code>{html.escape(details)}</code>" if details else ""

    alert_text = (
        f"🛡️ <b>NSP GUARD</b> · <code>ADMIN INCIDENT NOTIFICATION</code>\n"
        f"━━━━━━━━━━━━━━━━━━━━━\n\n"
        f"🔴 <b>HIGH-SEVERITY THREAT NEUTRALIZED</b>\n\n"
        f"<blockquote>\n"
        f"👥 <b>Group:</b> <code>{html.escape(chat_title or 'Telegram Group')}</code> (<code>{chat_id}</code>)\n"
        f"👤 <b>Sender:</b> <a href=\"tg://user?id={sender_id}\">{html.escape(sender_name or 'User')}</a> (<code>{sender_id}</code>)\n"
        f"📄 <b>Payload:</b> <code>{html.escape(item_name)}</code> ({html.escape(item_type)})\n"
        f"🦠 <b>Threat:</b> <code>{html.escape(threat_label)}</code>\n"
        f"📊 <b>Risk Score:</b> <code>{threat_score} / 100</code>\n"
        f"⚡ <b>Action Taken:</b> {status_text}"
        f"{mute_text}"
        f"{hash_line}\n"
        f"⏱️ <b>Timestamp:</b> <code>{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}</code>\n"
        f"</blockquote>"
    )
    send_telegram_message(admin_id, alert_text, parse_mode="HTML")


async def parallel_download_document(client, document, dest_path: str, progress_cb=None, max_workers: int = 24, workers_per_connection: int = 2) -> bool:
    """Downloads a document using a high-throughput multi-channel MTProto chunk pipeline with connection multiplexing."""
    from telethon import utils
    from telethon.network import MTProtoSender
    from telethon.tl.functions.upload import GetFileRequest

    file_size = document.size
    part_size = 512 * 1024  # 512 KB (maximum MTProto chunk size)
    part_count = (file_size + part_size - 1) // part_size

    # Establish connections based on requested workers and workers_per_connection (up to 4 connections to avoid Telegram MTProto flood 429)
    target_connections = min(4, max(1, math.ceil(max_workers / max(1, workers_per_connection))))
    target_connections = min(target_connections, max(1, part_count))

    dc_id, input_location = utils.get_input_location(document)
    senders = []
    owned_senders = []

    if hasattr(client, '_get_dc') and hasattr(client, '_connection') and hasattr(client, 'session'):
        try:
            dc = await client._get_dc(dc_id)
            auth_key = client.session.auth_key if dc_id == getattr(client.session, 'dc_id', None) else None

            # First connection handles cross-DC auth export/import if needed
            first_sender = MTProtoSender(auth_key, loggers=client._log)
            await first_sender.connect(client._connection(
                dc.ip_address, dc.port, dc.id, loggers=client._log, proxy=client._proxy
            ))
            if not auth_key:
                from telethon.tl.alltlobjects import LAYER
                from telethon.tl.functions import InvokeWithLayerRequest
                from telethon.tl.functions.auth import ExportAuthorizationRequest, ImportAuthorizationRequest
                auth = await client(ExportAuthorizationRequest(dc_id))
                client._init_request.query = ImportAuthorizationRequest(id=auth.id, bytes=auth.bytes)
                req = InvokeWithLayerRequest(LAYER, client._init_request)
                await first_sender.send(req)
                auth_key = first_sender.auth_key
            senders.append(first_sender)
            owned_senders.append(first_sender)

            async def _connect_additional():
                s = MTProtoSender(auth_key, loggers=client._log)
                await s.connect(client._connection(
                    dc.ip_address, dc.port, dc.id, loggers=client._log, proxy=client._proxy
                ))
                return s

            if target_connections > 1:
                extra = await asyncio.gather(*[_connect_additional() for _ in range(target_connections - 1)])
                senders.extend(extra)
                owned_senders.extend(extra)
        except Exception as exc:
            print(f"[Parallel MTProto Pool] Multi-sender init notice: {exc}; falling back to shared sender")
            senders.clear()
            for s in owned_senders:
                try:
                    await s.disconnect()
                except Exception:
                    pass
            owned_senders.clear()

    # Fallback to client's default sender if pool setup failed or under test mocks
    if not senders:
        if dc_id and hasattr(client, 'session') and dc_id != getattr(client.session, 'dc_id', None) and hasattr(client, '_borrow_exported_sender'):
            senders = [await client._borrow_exported_sender(dc_id)]
        elif hasattr(client, '_sender'):
            senders = [client._sender]
        else:
            senders = [client]

    worker_count = min(part_count, max_workers) if part_count > 0 else 1
    worker_senders = [senders[i % len(senders)] for i in range(worker_count)]

    fd = os.open(dest_path, os.O_RDWR | os.O_CREAT | os.O_TRUNC)
    os.ftruncate(fd, file_size)

    queue = asyncio.Queue()
    for idx in range(part_count):
        queue.put_nowait(idx)

    downloaded = 0

    async def worker(worker_sender, worker_id):
        nonlocal downloaded
        while True:
            try:
                part_idx = queue.get_nowait()
            except asyncio.QueueEmpty:
                break

            offset = part_idx * part_size
            limit = part_size
            expected = min(part_size, file_size - offset)

            for attempt in range(4):
                try:
                    res = await asyncio.wait_for(
                        client._call(worker_sender, GetFileRequest(input_location, offset=offset, limit=limit)),
                        timeout=25.0
                    )
                    chunk = res.bytes
                    if len(chunk) != expected:
                        raise OSError(f"Incomplete Telegram chunk: got {len(chunk)}, expected {expected}")
                    os.pwrite(fd, chunk, offset)
                    downloaded += len(chunk)
                    if progress_cb:
                        progress_cb(downloaded, file_size)
                    break
                except Exception as e:
                    err_str = str(e).lower()
                    if attempt == 3:
                        raise
                    if "429" in err_str or "flood" in err_str:
                        await asyncio.sleep(2.0 * (attempt + 1))
                    else:
                        await asyncio.sleep(0.2 * (attempt + 1))

            queue.task_done()

    workers = []
    try:
        workers = [asyncio.create_task(worker(s, i)) for i, s in enumerate(worker_senders)]
        await asyncio.gather(*workers)
    except Exception:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        raise
    finally:
        os.close(fd)
        if owned_senders:
            await asyncio.gather(*[s.disconnect() for s in owned_senders], return_exceptions=True)

    return downloaded == file_size and os.path.exists(dest_path) and os.path.getsize(dest_path) == file_size

import threading
import shutil
import sqlite3

_SESSION_CLONE_LOCK = threading.Lock()


def _clone_sqlite_session(src_session_base: str, dst_session_base: str) -> bool:
    """Safely clones a persistent Telethon SQLite session into a per-download isolated file."""
    src_file = f"{src_session_base}.session"
    dst_file = f"{dst_session_base}.session"
    if not os.path.exists(src_file):
        return False
    with _SESSION_CLONE_LOCK:
        try:
            src_conn = sqlite3.connect(f"file:{src_file}?mode=ro", uri=True, timeout=10)
            dst_conn = sqlite3.connect(dst_file, timeout=10)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
            return True
        except Exception:
            try:
                shutil.copy2(src_file, dst_file)
                return True
            except Exception:
                return False


async def download_via_telethon(chat_id: str, message_id: str, dest_path: str, status_msg_id: str = None, file_name: str = "", session_name: str = None, extracted_context: dict = None) -> bool:
    """Download large media (up to 2 GB) directly from Telegram MTProto servers with 20x concurrency and cryptg acceleration."""
    if not TELEGRAM_API_ID or not TELEGRAM_API_HASH:
        print("[Telethon] API credentials missing, skipping MTProto download.")
        return False

    client = None
    progress_writer = None
    session_str = os.getenv("TELEGRAM_SESSION_STRING", "").strip()
    persistent_session = "/root/siscan-bot/nspguard_session"
    session_path = ""

    try:
        from telethon import TelegramClient
        if session_str:
            from telethon.sessions import StringSession
            session_target = StringSession(session_str)
            session_path = "string_session"
            print(f"[Telethon] Connecting MTProto client via authenticated StringSession to stream message_id={message_id}...")
        elif session_name:
            session_path = session_name
            session_target = session_path
            print(f"[Telethon] Connecting MTProto client via custom session to stream message_id={message_id}...")
        elif os.path.exists(f"{persistent_session}.session"):
            session_path = f"/tmp/nsp_session_{os.getpid()}_{threading.get_ident()}_{int(time.monotonic() * 1000)}"
            if not _clone_sqlite_session(persistent_session, session_path):
                session_path = persistent_session
            session_target = session_path
            print(f"[Telethon] Connecting MTProto client via isolated session clone to stream message_id={message_id}...")
        else:
            session_path = f"/tmp/nsp_session_{os.getpid()}_{threading.get_ident()}_{int(time.monotonic() * 1000)}"
            session_target = session_path
            print(f"[Telethon] Connecting MTProto client to stream message_id={message_id} in chat={chat_id}...")

        client = TelegramClient(session_target, int(TELEGRAM_API_ID), TELEGRAM_API_HASH)
        await client.connect()
        if not await client.is_user_authorized():
            await client.start(bot_token=TELEGRAM_BOT_TOKEN)

        try:
            entity = await client.get_entity(int(chat_id))
        except Exception as ee:
            print(f"[Telethon] Direct get_entity failed ({ee}), refreshing dialogs cache...")
            try:
                await client.get_dialogs(limit=30)
                entity = await client.get_entity(int(chat_id))
            except Exception as ee2:
                print(f"[Telethon] Dialogs get_entity failed ({ee2}), attempting Peer resolution...")
                from telethon.tl.types import PeerChannel, PeerChat, PeerUser
                cid = int(chat_id)
                if str(cid).startswith("-100"):
                    entity = await client.get_input_entity(PeerChannel(int(str(cid)[4:])))
                elif cid < 0:
                    entity = await client.get_input_entity(PeerChat(-cid))
                else:
                    entity = await client.get_input_entity(PeerUser(cid))

        msg = await client.get_messages(entity, ids=int(message_id))
        if not msg or not msg.media:
            print(f"[Telethon] Message {message_id} has no media attachment.")
            return False

        if extracted_context is not None:
            c_text = getattr(msg, "text", "") or getattr(msg, "message", "") or ""
            c_ents = getattr(msg, "entities", None)
            extracted_context["caption_text"] = c_text
            extracted_context["caption_candidates"] = extract_candidate_passwords(c_text, c_ents)

        tot_size = msg.document.size if hasattr(msg, 'document') and msg.document else (msg.file.size if hasattr(msg, 'file') and msg.file else 0)
        if tot_size >= 100 * 1024 * 1024:
            concurrency = 8
        elif tot_size >= 30 * 1024 * 1024:
            concurrency = 6
        elif tot_size >= 10 * 1024 * 1024:
            concurrency = 4
        else:
            concurrency = 2

        is_batch = os.getenv("BATCH_ACTIVE", "0") in ("1", "true")
        if status_msg_id and not is_batch:
            size_header = f"📦 <b>ទំហំ (Size):</b> <code>{tot_size / 1048576:.1f} MB</code>\n" if tot_size else ""
            edit_telegram_message(chat_id, status_msg_id, (
                f"🛡️ <b>NSP GUARD</b> · <b>កំពុងទទួលឯកសារ (Receiving File)</b>\n"
                f"━━━━━━━━━━━━━━━━━━━━━\n\n"
                f"<blockquote>\n"
                f"📄 <b>ឯកសារ (File):</b> <code>{html.escape(file_name)}</code>\n"
                f"{size_header}"
                f"⏳ <b>ដំណើរការ (Progress):</b> <code>[░░░░░░░░░░]</code> 0%\n"
                f"🔄 <b>ស្ថានភាព (Status):</b> បានភ្ជាប់ · កំពុងទាញយកទិន្នន័យ (Connected · Streaming)...\n"
                f"</blockquote>\n\n"
                f"<i>កំពុងបញ្ជូនត្រង់ទៅកាន់ Cloud Sandbox ដើម្បីវិភាគកូដស៊ីជម្រៅ...</i>"
            ), parse_mode="HTML", timeout=8)
            progress_writer = TelegramTransferProgress(
                edit_telegram_message, chat_id, status_msg_id, file_name,
                tot_size, concurrency).start()

        def telethon_progress(current, total):
            if progress_writer is not None:
                progress_writer.update(current, total)

        downloaded_ok = False
        if hasattr(msg, 'document') and msg.document and msg.document.size > 2 * 1024 * 1024:
            print(f"[Telethon] Starting {concurrency}x parallel MTProto multi-channel pipeline...")
            try:
                downloaded_ok = await asyncio.wait_for(
                    parallel_download_document(client, msg.document, dest_path, progress_cb=telethon_progress, max_workers=concurrency),
                    timeout=480
                )
            except Exception as pe:
                print(f"[Telethon Multi-Worker Fallback] Parallel stream error ({pe}), pausing and falling back to direct stream...")
                await asyncio.sleep(2.0)
                downloaded_ok = False

        if not downloaded_ok:
            print("[Telethon] Streaming media with part_size_kb=512, cryptg C acceleration, and live progress updates...")
            if hasattr(msg, 'document') and msg.document:
                download_coro = client.download_file(msg.document, file=dest_path, part_size_kb=512, progress_callback=telethon_progress)
            else:
                download_coro = client.download_media(msg, file=dest_path, progress_callback=telethon_progress)
            await asyncio.wait_for(download_coro, timeout=600)

        if os.path.exists(dest_path) and os.path.getsize(dest_path) > 0:
            print(f"[Telethon] Successfully downloaded {os.path.getsize(dest_path)} bytes.")
            return True
    except asyncio.TimeoutError:
        print("[Telethon Error] Download timed out after 600 seconds.")
    except Exception as e:
        print(f"[Telethon Error] {e}")
        traceback.print_exc()
    finally:
        if progress_writer is not None:
            try:
                await progress_writer.stop()
            except Exception as exc:
                print(f'[Progress] Shutdown error: {type(exc).__name__}', flush=True)
        if client:
            try:
                await client.disconnect()
            except Exception:
                pass
        if session_path.startswith("/tmp/nsp_session_"):
            for ext in ["", ".session", ".session-journal"]:
                s_file = f"{session_path}{ext}"
                if os.path.exists(s_file):
                    try:
                        os.remove(s_file)
                    except Exception:
                        pass
    return False


def download_via_bot_api(file_id: str, dest_path: str) -> bool:
    """Fallback download for files < 20 MB using standard Bot API."""
    print(f"[Bot API] Attempting getFile for file_id={file_id}...")
    get_file_url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/getFile?file_id={file_id}"
    req = urllib.request.Request(get_file_url)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.load(resp)
            if not data.get("ok"):
                print(f"[Bot API] getFile returned not ok: {data}")
                return False
            file_path = data["result"]["file_path"]

        download_url = f"https://api.telegram.org/file/bot{TELEGRAM_BOT_TOKEN}/{file_path}"
        print("[Bot API] Downloading requested Telegram file...")
        urllib.request.urlretrieve(download_url, dest_path)
        return os.path.exists(dest_path) and os.path.getsize(dest_path) > 0
    except Exception as e:
        print(f"[Bot API Error] {e}")
        return False

async def main():
    if len(sys.argv) < 3:
        print("Usage: python scan_cli.py <file_id> <chat_id> [file_name] [message_id] [status_msg_id] [scan_id]")
        sys.exit(1)

    file_id = sys.argv[1]
    chat_id = sys.argv[2]
    file_name = sys.argv[3] if len(sys.argv) > 3 else "unknown_file.bin"
    message_id = sys.argv[4] if len(sys.argv) > 4 and sys.argv[4].strip() else None
    status_msg_id = sys.argv[5] if len(sys.argv) > 5 and sys.argv[5].strip() else None
    scan_id = sys.argv[6] if len(sys.argv) > 6 and sys.argv[6].strip() else f"scan_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"
    cli_password = sys.argv[7] if len(sys.argv) > 7 and sys.argv[7].strip() else os.getenv("ARCHIVE_PASSWORD", "").strip() or None

    print(f"[Scan Runner] Starting scan: file_id={file_id}, chat_id={chat_id}, name={file_name}, scan_id={scan_id}")

    if not TELEGRAM_BOT_TOKEN:
        print("[Scan Runner] ERROR: TELEGRAM_BOT_TOKEN is not set.")
        sys.exit(1)

    is_batch = os.getenv("BATCH_ACTIVE", "0") in ("1", "true")

    def set_progress(bar: str, stage_text: str):
        if not status_msg_id or is_batch:
            return
        msg = (
            f"🛡️ <b>NSP GUARD</b> · <b>កំពុងដំណើរការវិភាគ</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━━\n\n"
            f"<blockquote>\n"
            f"📄 <b>ឯកសារ:</b> <code>{html.escape(file_name)}</code>\n"
            f"⏳ <b>ដំណាក់កាល:</b> <code>[{bar}]</code> {html.escape(stage_text)}\n"
            f"</blockquote>\n\n"
            f"<i>កំពុងផ្ទៀងផ្ទាត់ជាមួយម៉ាស៊ីនសុវត្ថិភាព Cloud Sandbox...</i>"
        )
        edit_telegram_message(chat_id, status_msg_id, msg, parse_mode='HTML', timeout=8)

    # 1. Stage 1: Download
    temp_dir = "/tmp/azure_scans"
    os.makedirs(temp_dir, exist_ok=True)
    local_path = os.path.join(temp_dir, os.path.basename(file_name))

    downloaded = False
    extracted_context = {}
    if message_id:
        react_telegram_message(chat_id, message_id, "👀")
        # Retry transient fast failures up to 3 times with exponential backoff.
        for attempt in range(1, 4):
            started = time.monotonic()
            downloaded = await download_via_telethon(
                chat_id, message_id, local_path,
                status_msg_id=status_msg_id,
                file_name=file_name,
                extracted_context=extracted_context
            )
            if downloaded:
                break
            if os.path.exists(local_path):
                try:
                    os.remove(local_path)
                except OSError:
                    pass
            if attempt < 3 and time.monotonic() - started < 90:
                delay = 2 * attempt + 1
                print(f"[Scan Runner] Telethon download failed quickly; retrying ({attempt + 1}/3) in {delay}s...")
                await asyncio.sleep(delay)
            else:
                break
        # Fallback to Bot API for <=20 MB files if Telethon session had a transient issue
        if not downloaded and file_id:
            print("[Scan Runner] Telethon failed; trying Bot API fallback download...")
            for attempt in range(1, 3):
                downloaded = download_via_bot_api(file_id, local_path)
                if downloaded:
                    break
                if os.path.exists(local_path):
                    try:
                        os.remove(local_path)
                    except OSError:
                        pass
                if attempt < 2:
                    await asyncio.sleep(2)
    else:
        for attempt in range(1, 4):
            set_progress("■░░░", "កំពុងទាញយកឯកសារពី Telegram...")
            downloaded = download_via_bot_api(file_id, local_path)
            if downloaded:
                break
            if os.path.exists(local_path):
                try:
                    os.remove(local_path)
                except OSError:
                    pass
            if attempt < 3:
                time.sleep(2 * attempt)

    # Compile candidate passwords from message caption and CLI/environment
    candidate_passwords = extracted_context.get("caption_candidates", [])
    if cli_password and cli_password not in candidate_passwords:
        candidate_passwords.insert(0, cli_password)
    if candidate_passwords:
        print(f"[Scan Runner] Candidate archive passwords: {candidate_passwords}")

    if not downloaded or not os.path.exists(local_path):
        err_msg = (
            f"🛡️ <b>NSP GUARD</b> · <b>ការជូនដំណឹងអំពីការបញ្ជូន</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━━\n\n"
            f"⚪ <b>មិនអាចទាញយកទិន្នន័យបានពេញលេញ</b>\n\n"
            f"<blockquote>\n"
            f"📄 <b>ឯកសារ:</b> <code>{html.escape(file_name)}</code>\n"
            f"⚠️ <b>ស្ថានភាព:</b> បណ្ដាញតេឡេក្រាមមានបញ្ហាតភ្ជាប់ ឬផុតកំណត់\n"
            f"</blockquote>\n\n"
            f"📋 <b>ការវិភាគ</b>\n"
            f"<blockquote>ការទាញយកឯកសារពីម៉ាស៊ីនបម្រើ Telegram មិនបានជោគជ័យ ឬកម្រិតបញ្ជូនលើសកំណត់។ សូមព្យាយាមផ្ញើឯកសារមកម្ដងទៀត។</blockquote>"
        )
        if not is_batch:
            delivered = False
            if status_msg_id:
                delivered = edit_telegram_message(chat_id, status_msg_id, err_msg, parse_mode="HTML")
            if not delivered:
                send_telegram_message(chat_id, err_msg, parse_mode="HTML")

        # Always save an Unverified scan record so repo history records the result and bot queue releases the slot
        if scan_id:
            results_dir = os.path.join(os.path.dirname(__file__), "scan_results")
            os.makedirs(results_dir, exist_ok=True)
            scan_file_path = os.path.join(results_dir, f"{scan_id}.json")
            try:
                file_unique_id = os.getenv("FILE_UNIQUE_ID", "").strip() or None
                fail_record = {
                    "scan_id": scan_id,
                    "chat_id": str(chat_id),
                    "filename": file_name,
                    "file_unique_id": file_unique_id,
                    "size_bytes": 0,
                    "size_formatted": "Unknown",
                    "sha256": "",
                    "entropy": 0.0,
                    "verdict": "Unverified",
                    "threat_score": 0,
                    "threat_label": None,
                    "archive_password_used": None,
                    "detected_threats": [],
                    "heuristic_findings": ["Telegram download was interrupted by network timeout or transport rate limit."],
                    "explanation": {
                        "category": "download_failed",
                        "en": "File could not be downloaded from Telegram servers due to temporary rate limits or timeout.",
                        "km": "មិនអាចទាញយកឯកសារពី Telegram បានដោយសារបណ្ដាញមានបញ្ហាតភ្ជាប់ ឬកម្រិតបញ្ជូនលើសកំណត់។",
                        "action_en": "Please try sending the file again.",
                        "action_km": "សូមព្យាយាមផ្ញើឯកសារមកម្ដងទៀត។"
                    },
                    "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
                }
                with open(scan_file_path, "w", encoding="utf-8") as f:
                    json.dump(fail_record, f, indent=2)
                print(f"[Scan Runner] Download failure record saved to {scan_file_path}")
            except Exception as fe:
                print(f"[Scan Runner] Failed to save failure record: {fe}")
        await notify_cloud_backend(
            scan_id=scan_id, file_id=file_id, file_name=file_name, chat_id=chat_id,
            message_id=message_id, status_msg_id=status_msg_id,
            verdict="Unverified", threat_label="Download failed",
        )
        sys.exit(0)

    file_size = os.path.getsize(local_path)
    size_formatted = f"{file_size / (1024 * 1024):.2f} MB" if file_size >= 1048576 else f"{file_size / 1024:.1f} KB"

    # 2. Stage 2: Antivirus & Threat Databases
    set_progress("■■░░", "កំពុងផ្ទៀងផ្ទាត់ជាមួយប្រព័ន្ធទិន្នន័យមេរោគសកល...")

    # 3. Stage 3 & 4: Pipeline Execution (with 1 automatic retry on transient runtime error)
    print(f"[Scan Runner] Executing multi-engine scan on {local_path} ({file_size} bytes)...")
    try:
        set_progress("■■■░", "កំពុងដំណើរការវិភាគកូដ និងរចនាសម្ព័ន្ធ...")
        result = None
        last_scan_exc = None
        cli_scan_mode = "group" if os.getenv("NSP_SCAN_MODE", "full").strip().lower() == "group" else "full"
        for scan_attempt in range(1, 3):
            try:
                result = await scan_file_pipeline(
                    local_path,
                    original_filename=file_name,
                    candidate_passwords=candidate_passwords,
                    user_password=cli_password,
                    scan_mode=cli_scan_mode,
                )
                break
            except Exception as exc:
                last_scan_exc = exc
                print(f"[Scan Runner] Pipeline attempt {scan_attempt}/2 error: {type(exc).__name__}: {exc}")
                if scan_attempt < 2:
                    await asyncio.sleep(2)
        if result is None:
            raise last_scan_exc or RuntimeError("Scan pipeline failed after retry")

        # Capture malicious sample to Quarantine Vault before cleanup
        if result.get("verdict") in ("Malicious", "Suspicious") and os.path.exists(local_path):
            # 1. Local homelab quarantine
            if os.path.exists("/root/siscan-bot/quarantine.py"):
                try:
                    if "/root/siscan-bot" not in sys.path:
                        sys.path.insert(0, "/root/siscan-bot")
                    import quarantine
                    quarantine.quarantine_sample(local_path, file_name, result)
                    print(f"[Vault] Quarantined sample locally: {file_name}")
                except Exception as qe:
                    print(f"[Vault Local Error] {qe}")

            # 2. Remote Azure to Homelab Vault submit
            vault_url = os.getenv("VAULT_SUBMIT_URL", "").strip()
            if vault_url and vault_url.startswith("http"):
                try:
                    with open(local_path, "rb") as vf:
                        vbytes = vf.read()
                    vreq = urllib.request.Request(
                        vault_url,
                        data=vbytes,
                        headers={
                            "Content-Type": "application/octet-stream",
                            "X-Filename": urllib.parse.quote(file_name),
                            "X-Verdict": result["verdict"],
                            "X-Score": str(result["threat_score"]),
                            "X-Threat": urllib.parse.quote(result.get("threat_label") or ""),
                            "X-Chat-ID": str(chat_id),
                            "X-Scan-ID": str(scan_id),
                            "X-Cloud-Token": os.getenv("VAULT_CALLBACK_TOKEN", "")
                        },
                        method="POST"
                    )
                    with urllib.request.urlopen(vreq, timeout=15) as vresp:
                        print(f"[Vault Cloud] Successfully submitted sample to vault: {vresp.status}")
                except Exception as ve:
                    print(f"[Vault Cloud Submit Error] {ve}")

    except Exception as e:
        traceback.print_exc()
        err_msg = (
            f"🛡️ <b>NSP GUARD</b> · <b>លទ្ធផលត្រួតពិនិត្យ</b>\n"
            f"━━━━━━━━━━━━━━━━━━━━━\n\n"
            f"⚪ <b>ការផ្ទៀងផ្ទាត់មិនពេញលេញ</b>\n\n"
            f"<blockquote>\n"
            f"📄 <b>ឯកសារ:</b> <code>{html.escape(file_name)}</code>\n"
            f"⚠️ <b>ស្ថានភាព:</b> កំហុសបច្ចេកទេសក្នុងដំណើរការ\n"
            f"</blockquote>\n\n"
            f"📋 <b>ការវិភាគ</b>\n"
            f"<blockquote>ការត្រួតពិនិត្យមិនអាចបញ្ចប់បានក្នុងកំឡុងពេលកំណត់ ({html.escape(str(e))})។</blockquote>\n\n"
            f"💡 <b>ការណែនាំ</b>\n"
            f"ការពិនិត្យមិនទាន់ចប់សព្វគ្រប់។ សូមកុំទាន់សន្និដ្ឋានថាឯកសារនេះមានសុវត្ថិភាព។"
        )
        if not is_batch:
            if status_msg_id:
                edit_telegram_message(chat_id, status_msg_id, err_msg, parse_mode="HTML")
            else:
                send_telegram_message(chat_id, err_msg, parse_mode="HTML")
        await notify_cloud_backend(
            scan_id=scan_id, file_id=file_id, file_name=file_name, chat_id=chat_id,
            message_id=message_id, status_msg_id=status_msg_id,
            verdict="Unverified", threat_label="Scan pipeline error",
        )
        vault_url = os.getenv("VAULT_SUBMIT_URL", "").strip()
        if vault_url and vault_url.startswith("http"):
            try:
                done_url = vault_url.replace(
                    "/api/vault/submit",
                    f"/api/scan/done?scan_id={urllib.parse.quote(scan_id)}&verdict=Unverified&score=0",
                )
                urllib.request.urlopen(urllib.request.Request(done_url, headers={"X-Cloud-Token": os.getenv("VAULT_CALLBACK_TOKEN", "")}), timeout=3)
            except Exception:
                pass
        sys.exit(1)
    finally:
        if os.path.exists(local_path):
            try:
                os.remove(local_path)
            except Exception:
                pass

    # 4. Format Natural, Professional Security Report
    verdict = result["verdict"]
    threat_score = result["threat_score"]
    entropy_val = result["entropy"]
    sha256_hash = result["hashes"]["sha256"]
    threat_label = result.get("threat_label")
    detected_threats = result.get("detected_threats", [])
    heuristic_findings = result.get("heuristic_findings", [])
    report = render_scan_result({**result, "filename": file_name,
                                 "size_formatted": size_formatted, "status": "completed"})
    # Results are already complete: no redundant report/history buttons.
    inline_keyboard = None

    # Set Telegram emoji reaction on target message
    verdict_emoji = {
        "Clean": "👌",
        "Suspicious": "👀",
        "Malicious": "😱",
        "Unverified": "🤨"
    }.get(verdict, "👌")
    if message_id:
        react_telegram_message(chat_id, message_id, verdict_emoji)

    # 5. Notify NSP Guard Serverless Callback FIRST when configured (single source of truth for
    #    group deletes, strikes, batch cards, and admin alerts -> prevents duplicate alerts & double-deletes).
    vt_info = result.get("virustotal") or {}
    resolved_mal_count = int(vt_info.get("malicious") or result.get("malicious_count") or 0)
    resolved_total_vendors = int(vt_info.get("total") or result.get("total_vendors") or 70)
    callback_delivered = False
    if scan_id and (CLOUD_CALLBACK_URL or TGCLOUD_TOKEN):
        callback_delivered = await notify_cloud_backend(
            scan_id=scan_id, file_id=file_id, file_name=file_name, chat_id=chat_id,
            message_id=message_id, status_msg_id=status_msg_id,
            verdict=verdict, threat_score=threat_score, threat_label=threat_label or "",
            malicious_count=resolved_mal_count,
            total_vendors=resolved_total_vendors,
            sha256=sha256_hash,
            report=report,
        )

    # 6. Direct Telegram fallback delivery (only when callback was not configured or failed)
    is_group = scan_id.startswith("grp_") or str(chat_id).startswith("-")
    is_batch = os.getenv("BATCH_ACTIVE", "0") in ("1", "true")
    if not callback_delivered:
        if is_group:
            # Group guardian markup: only Khmer explanation if available, never show vault or history buttons
            grp_markup = None

            message_thread_id = os.getenv("MESSAGE_THREAD_ID", "").strip() or None
            if verdict == "Malicious":
                moderation = decide_community_file_action(verdict, detected_threats)
                deletion_ok = bool(moderation.action == 'remove' and message_id and delete_telegram_message(chat_id, message_id))
                sender_id = os.getenv("SENDER_ID", "").strip()
                sender_name = os.getenv("SENDER_NAME", "User").strip()
                chat_title = os.getenv("CHAT_TITLE", "Telegram Group").strip()
                muted = False
                if (sender_id and deletion_ok and threat_score >= 90 and
                        moderation.reason == 'signature_detection' and
                        os.getenv('NSP_GUARD_AUTO_MUTE','0') == '1'):
                    muted = restrict_telegram_chat_member(chat_id, sender_id)

                mute_note = "\n▸ <b>ចំណាត់ការ:</b> បានបិទសិទ្ធិផ្ញើសារអ្នកផ្ញើរយៈពេល 24 ម៉ោង។" if muted else ""
                removal_note = ('បានលុបឯកសារមេរោគចេញដោយស្វ័យប្រវត្តិ។' if deletion_ok else
                                'បានរាយការណ៍ជូន Admin ដើម្បីពិនិត្យលុបឯកសារ។'
                                if moderation.action != 'remove' else 'សូម Admin ជួយពិនិត្យលុបឯកសារនេះ។')
                alert = (
                    f"🛡️ <b>NSP GUARD</b> · <b>ប្រកាសអាសន្នសុវត្ថិភាព</b>\n"
                    f"━━━━━━━━━━━━━━━━━━━━━\n\n"
                    f"🔴 <b>បានរកឃើញមេរោគគ្រោះថ្នាក់</b>\n\n"
                    f"<blockquote>\n"
                    f"📄 <b>ឯកសារ:</b> <code>{html.escape(file_name)}</code>\n"
                    f"🦠 <b>ប្រភេទមេរោគ:</b> {html.escape(threat_label or 'មេរោគបង្កគ្រោះថ្នាក់')}\n"
                    f"📊 <b>កម្រិតហានិភ័យ:</b> <code>{threat_score} / 100</code>"
                    f"{mute_note}\n"
                    f"</blockquote>\n\n"
                    f"⚠️ <b>ចំណាំ</b>\n"
                    f"{removal_note}"
                )
                if not is_batch:
                    send_telegram_message(chat_id, alert, parse_mode="HTML", reply_markup=grp_markup, reply_to_message_id=message_id, message_thread_id=message_thread_id)
                alert_admin_incident(chat_title, chat_id, sender_name, sender_id, "File", file_name, threat_label or "Malicious Payload", threat_score, details=sha256_hash, muted=muted, removed=deletion_ok)
            elif verdict == "Suspicious":
                alert = (
                    f"🛡️ <b>NSP GUARD</b> · <b>ការជូនដំណឹងសុវត្ថិភាព</b>\n"
                    f"━━━━━━━━━━━━━━━━━━━━━\n\n"
                    f"🟡 <b>ឯកសារគួរឱ្យសង្ស័យ</b>\n\n"
                    f"<blockquote>\n"
                    f"📄 <b>ឯកសារ:</b> <code>{html.escape(file_name)}</code>\n"
                    f"📊 <b>កម្រិតហានិភ័យ:</b> កម្រិតខ្ពស់ ({threat_score} / 100)\n"
                    f"</blockquote>\n\n"
                    f"💡 <b>ការណែនាំ</b>\n"
                    f"សមាជិកគួរមានការប្រុងប្រយ័ត្នខ្ពស់ ជៀសវាងការបើក ឬដំឡើងឯកសារនេះ។"
                )
                if not is_batch:
                    send_telegram_message(chat_id, alert, parse_mode="HTML", reply_markup=grp_markup, reply_to_message_id=message_id, message_thread_id=message_thread_id)
            elif verdict == "Clean":
                if not is_batch:
                    delivered = False
                    if status_msg_id:
                        delivered = edit_telegram_message(chat_id, status_msg_id, report, reply_markup=grp_markup)
                    if not delivered:
                        send_telegram_message(chat_id, report, parse_mode="HTML", reply_markup=grp_markup, reply_to_message_id=message_id, message_thread_id=message_thread_id)
            else:
                if not is_batch:
                    delivered = False
                    if status_msg_id:
                        delivered = edit_telegram_message(chat_id, status_msg_id, report, reply_markup=grp_markup)
                    if not delivered:
                        send_telegram_message(chat_id, report, parse_mode="HTML", reply_markup=grp_markup, reply_to_message_id=message_id, message_thread_id=message_thread_id)
        else:
            if not is_batch:
                delivered = False
                if status_msg_id:
                    delivered = edit_telegram_message(chat_id, status_msg_id, report, reply_markup=inline_keyboard)
                if not delivered:
                    send_telegram_message(chat_id, report, reply_markup=inline_keyboard)

    # 7. Save Scan Result to Repository History
    results_dir = os.path.join(os.path.dirname(__file__), "scan_results")
    os.makedirs(results_dir, exist_ok=True)
    scan_file_path = os.path.join(results_dir, f"{scan_id}.json")
    try:
        file_unique_id = os.getenv("FILE_UNIQUE_ID", "").strip() or None
        scan_record = {
            "scan_id": scan_id,
            "chat_id": str(chat_id),
            "filename": file_name,
            "file_unique_id": file_unique_id,
            "size_bytes": file_size,
            "size_formatted": size_formatted,
            "sha256": sha256_hash,
            "entropy": entropy_val,
            "verdict": verdict,
            "threat_score": threat_score,
            "threat_label": threat_label,
            "archive_password_used": result.get("archive_password_used"),
            "detected_threats": detected_threats,
            "heuristic_findings": heuristic_findings,
            "explanation": result.get("explanation"),
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }
        with open(scan_file_path, "w", encoding="utf-8") as f:
            json.dump(scan_record, f, indent=2)
        print(f"[Scan Runner] Scan record saved to {scan_file_path}")
    except Exception as e:
        print(f"[Scan Runner] Failed to save scan record: {e}")

    vault_url = os.getenv("VAULT_SUBMIT_URL", "").strip()
    if vault_url and vault_url.startswith("http"):
        try:
            q_verdict = urllib.parse.quote(str(verdict or "Clean"))
            q_score = urllib.parse.quote(str(int(threat_score or 0)))
            q_threat = urllib.parse.quote(str(threat_label or ""))
            done_url = vault_url.replace(
                "/api/vault/submit",
                f"/api/scan/done?scan_id={urllib.parse.quote(scan_id)}&verdict={q_verdict}&score={q_score}&threat={q_threat}",
            )
            urllib.request.urlopen(urllib.request.Request(done_url, headers={"X-Cloud-Token": os.getenv("VAULT_CALLBACK_TOKEN", "")}), timeout=3)
        except Exception:
            pass

if __name__ == "__main__":
    asyncio.run(main())
