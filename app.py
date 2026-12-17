import os
import asyncio
import tempfile
import threading
from typing import Dict, Any
from dotenv import load_dotenv

load_dotenv()

from scanner.pipeline import scan_file_pipeline

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
QUARANTINE_DIR = os.getenv("QUARANTINE_DIR", "/tmp/quarantine")
os.makedirs(QUARANTINE_DIR, exist_ok=True)

# ==========================================
# 1. Telegram Bot Service (Asyncio Background)
# ==========================================
async def start_telegram_bot():
    if not TELEGRAM_BOT_TOKEN:
        print("[Telegram Bot] TELEGRAM_BOT_TOKEN not provided. Running in Web-only mode.")
        return

    from aiogram import Bot, Dispatcher, types, F
    from aiogram.filters import Command
    from aiogram.enums import ParseMode

    bot = Bot(token=TELEGRAM_BOT_TOKEN)
    dp = Dispatcher()

    @dp.message(Command("start", "help"))
    async def send_welcome(message: types.Message):
        await message.reply(
            "🛡️ *Multi-Engine Cloud Virus Scanner*\n\n"
            "Send or forward any document, archive, or executable to this bot.\n\n"
            "• *Engines*: VirusTotal (70+ vendors), ClamAV daemon, YARA rules, and PE/macro heuristics.\n"
            "• *Cloud Transfer*: High-speed concurrent cloud pipeline.\n"
            "• *Privacy*: Files are scanned in a temporary memory sandbox and auto-shredded.",
            parse_mode=ParseMode.MARKDOWN
        )

    @dp.message(F.document | F.audio | F.video | F.photo)
    async def handle_file_upload(message: types.Message):
        status_msg = await message.reply("⏳ *Downloading file into cloud sandbox...*", parse_mode=ParseMode.MARKDOWN)

        doc = message.document or message.video or message.audio
        if not doc and message.photo:
            doc = message.photo[-1]

        filename = getattr(doc, "file_name", f"file_{doc.file_id[:8]}.bin")
        file_id = doc.file_id

        temp_path = os.path.join(QUARANTINE_DIR, f"scan_{doc.file_unique_id}_{filename}")

        try:
            # Download file from Telegram
            file_info = await bot.get_file(file_id)
            await bot.download_file(file_info.file_path, destination=temp_path)

            await bot.edit_message_text(
                "🔍 *Scanning across VirusTotal, ClamAV, YARA & Heuristics...*",
                chat_id=message.chat.id,
                message_id=status_msg.message_id,
                parse_mode=ParseMode.MARKDOWN
            )

            # Execute multi-engine pipeline
            result = await scan_file_pipeline(temp_path, original_filename=filename)

            # Format Response
            verdict = result["verdict"]
            v_emoji = "🟢 CLEAN" if verdict == "Clean" else "🟡 SUSPICIOUS" if verdict == "Suspicious" else "🔴 MALICIOUS"

            reasons_text = "\n".join([f"• {r}" for r in result["reasons"]]) if result["reasons"] else "• No malicious signatures detected."

            report = (
                f"🛡️ *Scan Report: {filename}*\n"
                f"━━━━━━━━━━━━━━━━━━━━━\n"
                f"*Verdict*: {v_emoji} (Score: *{result['threat_score']}/100*)\n"
                f"*Size*: {result['size_formatted']} | *Entropy*: `{result['entropy']}/8.0`\n\n"
                f"📊 *Engine Findings*:\n{reasons_text}\n\n"
                f"🔑 *SHA-256*:\n`{result['hashes']['sha256']}`"
            )

            await bot.edit_message_text(
                report,
                chat_id=message.chat.id,
                message_id=status_msg.message_id,
                parse_mode=ParseMode.MARKDOWN
            )

        except Exception as e:
            print(f"[Bot Error] {e}")
            await bot.edit_message_text(
                f"⚠️ *Scan Error*: {str(e)}",
                chat_id=message.chat.id,
                message_id=status_msg.message_id,
                parse_mode=ParseMode.MARKDOWN
            )
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except Exception:
                    pass

    print("[Telegram Bot] Bot polling started.")
    await dp.start_polling(bot)

def run_bot_in_thread():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(start_telegram_bot())

# ==========================================
# 2. Gradio Web Dashboard (Port 7860)
# ==========================================
def scan_web_file(file_obj):
    if not file_obj:
        return "Please upload a file to scan."

    filepath = file_obj.name
    filename = os.path.basename(filepath)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    res = loop.run_until_complete(scan_file_pipeline(filepath, original_filename=filename))

    verdict = res["verdict"]
    color = "#22c55e" if verdict == "Clean" else "#eab308" if verdict == "Suspicious" else "#ef4444"
    emoji = "🟢" if verdict == "Clean" else "🟡" if verdict == "Suspicious" else "🔴"

    reasons_html = "".join([f"<li>{r}</li>" for r in res["reasons"]]) if res["reasons"] else "<li>No threats identified</li>"

    html = f"""
    <div style="font-family: system-ui, sans-serif; padding: 16px; border: 1px solid #334155; border-radius: 8px; background: #0f172a; color: #f8fafc;">
        <div style="display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid #1e293b; padding-bottom: 12px; margin-bottom: 16px;">
            <h2 style="margin: 0; font-size: 1.25rem;">{filename}</h2>
            <span style="font-size: 1rem; font-weight: bold; background: {color}; color: #000; padding: 4px 12px; border-radius: 9999px;">
                {emoji} {verdict.upper()} ({res['threat_score']}/100)
            </span>
        </div>
        <p><strong>Size:</strong> {res['size_formatted']} &nbsp;|&nbsp; <strong>Entropy:</strong> {res['entropy']}/8.0</p>
        <p><strong>SHA-256:</strong> <code style="color: #38bdf8;">{res['hashes']['sha256']}</code></p>
        <div style="margin-top: 16px;">
            <h3 style="margin-bottom: 8px; font-size: 1rem;">Threat Findings:</h3>
            <ul style="color: #cbd5e1; padding-left: 20px;">
                {reasons_html}
            </ul>
        </div>
    </div>
    """
    return html

def launch_web_ui():
    import gradio as gr

    with gr.Blocks(title="Multi-Engine Virus Scanner", theme=gr.themes.Base()) as demo:
        gr.Markdown("# 🛡️ Multi-Engine Virus Scanner (VirusTotal-Style)")
        gr.Markdown("Upload any file to scan it across **VirusTotal, ClamAV, YARA rules, and static PE/Macro heuristics**.")

        with gr.Row():
            file_input = gr.File(label="Upload File for Analysis", type="filepath")

        scan_btn = gr.Button("Scan File", variant="primary")
        output_html = gr.HTML(label="Analysis Results")

        scan_btn.click(fn=scan_web_file, inputs=[file_input], outputs=[output_html])

    demo.launch(server_name="0.0.0.0", server_port=7860)

if __name__ == "__main__":
    # Start Telegram Bot in background thread if configured
    if TELEGRAM_BOT_TOKEN:
        bot_thread = threading.Thread(target=run_bot_in_thread, daemon=True)
        bot_thread.start()

    # Launch Gradio on main thread (Port 7860 for Hugging Face)
    launch_web_ui()
