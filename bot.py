#!/usr/bin/env python3
import sqlite3
import os
import logging
import random
import time
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import base64

logging.basicConfig(
    level=logging.WARNING,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/var/log/verification_bot.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

TOKEN = os.environ.get("VERIF_BOT_TOKEN")
if not TOKEN:
    logger.critical("❌ VERIF_BOT_TOKEN не установлен!")
    raise EnvironmentError("VERIF_BOT_TOKEN environment variable is required")

DB_PATH = "/root/verification.db"
MASTER_PASSWORD = os.environ.get("VERIF_MASTER_KEY")
if not MASTER_PASSWORD:
    logger.critical("❌ VERIF_MASTER_KEY не установлен!")
    raise EnvironmentError("VERIF_MASTER_KEY environment variable is required")

SALT = b"VerificationSystem_Salt_SecureKey"

verification_codes = {}
CODE_EXPIRE_SECONDS = 300
CODE_RESEND_COOLDOWN = 60

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        iterations=600000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

def get_cipher() -> Fernet:
    key = derive_key(MASTER_PASSWORD, SALT)
    return Fernet(key)

def decrypt_value(cipher: Fernet, value: str) -> str:
    if not value:
        return ""
    try:
        return cipher.decrypt(value.encode()).decode()
    except Exception:
        return "[encrypted]"

def generate_code() -> str:
    return str(random.randint(100000, 999999))

def send_verification_code(user_id: int) -> dict:
    try:
        if user_id in verification_codes:
            last_sent = verification_codes[user_id].get("sent_at", 0)
            if time.time() - last_sent < CODE_RESEND_COOLDOWN:
                remaining = CODE_RESEND_COOLDOWN - int(time.time() - last_sent)
                return {"ok": False, "error": f"Подождите {remaining} сек."}
        
        code = generate_code()
        expires = time.time() + CODE_EXPIRE_SECONDS
        
        verification_codes[user_id] = {
            "code": code,
            "expires": expires,
            "sent_at": time.time()
        }
        
        import requests
        response = requests.post(
            f"https://api.telegram.org/bot{TOKEN}/sendMessage",
            json={
                "chat_id": user_id,
                "text": f"🔐 <b>Ваш код верификации:</b>\n\n<code>{code}</code>\n\n⚠️ Код действителен 5 минут.\nВведите его на сайте для подтверждения.",
                "parse_mode": "HTML"
            },
            timeout=5
        )
        
        if response.status_code == 200:
            data = response.json()
            if data.get("ok"):
                return {"ok": True}
            else:
                logger.error(f"Telegram API error: {data}")
                return {"ok": False, "error": "Не удалось отправить сообщение. Проверьте что вы запустили бота."}
        else:
            logger.error(f"Telegram API HTTP error: {response.status_code}")
            return {"ok": False, "error": f"Ошибка Telegram API: {response.status_code}"}
            
    except Exception as e:
        logger.error(f"Send code error: {e}")
        return {"ok": False, "error": f"Ошибка отправки: {str(e)}"}

def verify_code(user_id: int, code: str) -> bool:
    if user_id not in verification_codes:
        return False
    
    vc = verification_codes[user_id]
    if time.time() > vc["expires"]:
        del verification_codes[user_id]
        return False
    
    if vc["code"] == code:
        del verification_codes[user_id]
        return True
    
    return False

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    user_id = update.effective_user.id
    await update.message.reply_text(
        f"🛡️ <b>Центр Верификации</b>\n\n"
        f"Ваш ID: <code>{user_id}</code>\n\n"
        "Команды:\n"
        "/status — проверить текущий статус",
        parse_mode="HTML"
    )

async def status_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    uid = str(update.effective_user.id)
    cipher = get_cipher()
    
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        
        cur.execute("SELECT user_id, description, about_text FROM requests WHERE status='approved'")
        rows = cur.fetchall()
        conn.close()
        
        found = False
        for encrypted_uid, encrypted_desc, encrypted_about in rows:
            try:
                decrypted_uid = decrypt_value(cipher, encrypted_uid)
                if decrypted_uid == uid:
                    found = True
                    desc = decrypt_value(cipher, encrypted_desc)
                    is_system = decrypt_value(cipher, encrypted_about)
                    
                    status_type = "Системный флаг" if is_system == "1" else "Кастомный статус"
                    await update.message.reply_text(
                        f"✅ <b>Ваш статус активен</b>\n\n"
                        f"Тип: {status_type}\n"
                        f"Описание: {desc or 'Без описания'}",
                        parse_mode="HTML"
                    )
                    break
            except:
                continue
        
        if not found:
            await update.message.reply_text("❌ <b>У вас нет активного статуса.</b>", parse_mode="HTML")
            
    except Exception as e:
        logger.error(f"Status check error: {e}")
        await update.message.reply_text("⚠️ Произошла ошибка при проверке статуса.")

async def error_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    logger.error(f"Update {update} caused error: {context.error}")

def main():
    if not os.path.exists(DB_PATH):
        logger.warning(f"⚠️ База данных {DB_PATH} не найдена. Создайте её через apply_status.py")
    
    app = Application.builder().token(TOKEN).build()
    
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("status", status_cmd))
    app.add_error_handler(error_handler)
    
    logger.info("✅ Бот запущен в безопасном режиме")
    
    app.run_polling(
        drop_pending_updates=True,
        allowed_updates=[Update.MESSAGE]
    )

if __name__ == "__main__":
    main()