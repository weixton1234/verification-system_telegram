#!/usr/bin/env python3
import json
import sqlite3
import os
import requests
import threading
import uuid
import hashlib
import time
import logging
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler
from collections import defaultdict
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import base64

DB_PATH = "/root/verification.db"
HTML_FILE = "/var/www/html/index.html"
BOT_TOKEN = os.environ.get("VERIF_BOT_TOKEN", "")
TELEGRAM_API = f"https://api.telegram.org/bot{BOT_TOKEN}"

MASTER_PASSWORD = os.environ.get("VERIF_MASTER_KEY")
if not MASTER_PASSWORD:
    raise EnvironmentError("❌ FATAL: VERIF_MASTER_KEY environment variable is not set.")

SALT = b"VerificationSystem_Salt_SecureKey"

RATE_LIMIT = 10
rate_limit_cache = defaultdict(list)

logging.basicConfig(
    level=logging.WARNING,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/var/log/verification_server.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

sys.path.insert(0, '/root')
try:
    from bot import send_verification_code, verify_code
except ImportError:
    def send_verification_code(user_id):
        return {"ok": False, "error": "bot module not loaded"}
    def verify_code(user_id, code):
        return False
    logger.warning("⚠️ Функции бота не импортированы")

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

def encrypt_value(cipher: Fernet, value: str) -> str:
    if not value:
        return ""
    return cipher.encrypt(value.encode()).decode()

def decrypt_value(cipher: Fernet, value: str) -> str:
    if not value:
        return ""
    try:
        return cipher.decrypt(value.encode()).decode()
    except:
        return value

ICONS = {
    "durov": 5800995289124838177, "major": 5336925683404802763,
    "rkn": 5800899949440800754, "ton": 5778244409271260914,
    "verified": 5325536405093384220,
    "fake": 5260254336713271225, "scam": 5262833739452420307,
    "hold": 6291816386410847066
}
DESCS = {
    "durov": "This account is verified as official by the representatives of Telegram.",
    "major": "Аккаунт верифицирован организацией Major",
    "rkn": "Registered in RKN", "ton": "Verified account of TON Foundation",
    "verified": "",
    "fake": "⚠️ Внимание: Многие пользователи сообщили, что этот канал/бот выдает себя за известное лицо или организацию.",
    "scam": "⚠️ Внимание: на этот аккаунт много жаловались в связи с мошенничеством или попытками выдать себя за официальный аккаунт. Будьте осторожны, особенно если у Вас попросят денег.",
    "hold": "Аккаунт верифицирован организацией «Hold»"
}

SYSTEM_FLAGS = {"verified", "fake", "scam"}
CUSTOM_STATUSES = {"durov", "major", "rkn", "ton", "hold", "custom"}

ALLOWED_STATUSES = list(ICONS.keys()) + ["custom", "remove"]

STATUS_NAMES = {
    "durov": "⭐ Durov Official", "major": "🔷 Major Verified",
    "rkn": "🛡️ RKN Registered", "ton": "💎 TON Foundation",
    "verified": "✅ Verified", "fake": "⚠️ Fake Warning",
    "scam": "🚫 Scam Alert", "custom": "✨ Кастомный статус",
    "remove": "🗑 Статус удалён", "hold": "🛡️ Hold Verified"
}

def check_rate_limit(ip: str) -> bool:
    now = time.time()
    rate_limit_cache[ip] = [t for t in rate_limit_cache[ip] if now - t < 60]
    if len(rate_limit_cache[ip]) >= RATE_LIMIT:
        return False
    rate_limit_cache[ip].append(now)
    return True

def notify_user(uid, statuses_applied):
    if not BOT_TOKEN:
        return
    try:
        status_names = [STATUS_NAMES.get(s, s) for s in statuses_applied]
        text = f"✅ Статусы установлены:\n" + "\n".join(f"• {n}" for n in status_names)
        requests.post(
            f"{TELEGRAM_API}/sendMessage",
            json={"chat_id": uid, "text": text},
            timeout=5
        )
    except Exception as e:
        logger.error(f"Notify error: {e}")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, f, *a):
        pass
    
    def _json(self, data, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-XSS-Protection", "1; mode=block")
        self.end_headers()
        self.wfile.write(json.dumps(data, ensure_ascii=False).encode())

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        client_ip = self.client_address[0]
        if not check_rate_limit(client_ip):
            self._json({"ok": False, "error": "Too many requests"}, 429)
            return

        if self.path in ["/", "/index.html"]:
            if os.path.exists(HTML_FILE):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(open(HTML_FILE, "rb").read())
            else:
                self._json({"error": "index.html not found"}, 404)
        elif self.path in ["/statuses", "/statuses.php"]:
            try:
                cipher = get_cipher()
                conn = sqlite3.connect(DB_PATH)
                cur = conn.cursor()
                cur.execute("SELECT user_id, icon_id, description, about_text FROM requests WHERE status='approved'")
                raw = cur.fetchall()
                conn.close()

                result = {}
                for encrypted_uid, encrypted_icon, encrypted_desc, encrypted_is_system in raw:
                    try:
                        decrypted_uid = decrypt_value(cipher, encrypted_uid)
                        decrypted_icon = decrypt_value(cipher, encrypted_icon)
                        decrypted_desc = decrypt_value(cipher, encrypted_desc)
                        decrypted_is_system = decrypt_value(cipher, encrypted_is_system)
                        
                        if decrypted_icon and decrypted_icon.isdigit():
                            status_obj = {
                                "icon": int(decrypted_icon),
                                "description": decrypted_desc or "Verified",
                                "is_system_flag": decrypted_is_system == "1"
                            }
                            if decrypted_uid not in result:
                                result[decrypted_uid] = []
                            result[decrypted_uid].append(status_obj)
                    except:
                        continue
                self._json(result)
            except Exception as e:
                logger.error(f"GET error: {e}")
                self._json({"ok": False, "error": "Internal server error"}, 500)

    def do_POST(self):
        client_ip = self.client_address[0]
        if not check_rate_limit(client_ip):
            self._json({"ok": False, "error": "Too many requests"}, 429)
            return

        if self.path in ["/send_code", "/send_code.php"]:
            try:
                length = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(length))
                user_id = data.get("user_id")
                
                if not user_id:
                    self._json({"ok": False, "error": "Missing user_id"}, 400)
                    return
                
                try:
                    user_id = int(user_id)
                except:
                    self._json({"ok": False, "error": "Invalid user_id"}, 400)
                    return
                
                result = send_verification_code(user_id)
                if result.get("ok"):
                    self._json({"ok": True, "message": "Код отправлен"})
                else:
                    self._json({"ok": False, "error": result.get("error", "Ошибка отправки")}, 400)
                return
            except json.JSONDecodeError:
                self._json({"ok": False, "error": "Invalid JSON"}, 400)
            except Exception as e:
                logger.error(f"Send code error: {e}")
                self._json({"ok": False, "error": "Internal server error"}, 500)
            return

        if self.path in ["/verify_code", "/verify_code.php"]:
            try:
                length = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(length))
                user_id = data.get("user_id")
                code = data.get("code")
                
                if not user_id or not code:
                    self._json({"ok": False, "error": "Missing user_id or code"}, 400)
                    return
                
                try:
                    user_id = int(user_id)
                except:
                    self._json({"ok": False, "error": "Invalid user_id"}, 400)
                    return
                
                if verify_code(user_id, str(code)):
                    self._json({"ok": True, "message": "Код подтверждён"})
                else:
                    self._json({"ok": False, "error": "Неверный или истёкший код"}, 403)
                return
            except json.JSONDecodeError:
                self._json({"ok": False, "error": "Invalid JSON"}, 400)
            except Exception as e:
                logger.error(f"Verify code error: {e}")
                self._json({"ok": False, "error": "Internal server error"}, 500)
            return

        if self.path in ["/statuses", "/statuses.php", "/api", "/webhook"]:
            try:
                length = int(self.headers.get("Content-Length", 0))
                if length > 10240:
                    self._json({"ok": False, "error": "Payload too large"}, 413)
                    return
                    
                data = json.loads(self.rfile.read(length))
                uid = data.get("user_id")
                status_list = data.get("statuses")
                
                if not status_list and "status" in data:
                    status_list = [data["status"]]
                
                if not uid or not status_list:
                    self._json({"ok": False, "error": "Missing user_id or statuses"}, 400)
                    return
                
                if not str(uid).lstrip('-').isdigit():
                    self._json({"ok": False, "error": "Invalid user_id"}, 400)
                    return
                
                for status in status_list:
                    if status not in ALLOWED_STATUSES:
                        self._json({"ok": False, "error": f"Invalid status: {status}"}, 400)
                        return
                
                if "remove" in status_list:
                    if len(status_list) > 1:
                        self._json({"ok": False, "error": "Cannot combine 'remove' with other statuses"}, 400)
                        return
                    cipher = get_cipher()
                    encrypted_uid = encrypt_value(cipher, str(uid))
                    conn = sqlite3.connect(DB_PATH)
                    cur = conn.cursor()
                    cur.execute("DELETE FROM requests WHERE user_id=? AND status='approved'", (encrypted_uid,))
                    conn.commit()
                    conn.close()
                    threading.Thread(target=notify_user, args=(uid, ["remove"]), daemon=True).start()
                    self._json({"ok": True, "message": "Статусы удалены"})
                    return
                
                has_system_flags = any(s in SYSTEM_FLAGS for s in status_list)
                has_custom_flags = any(s in CUSTOM_STATUSES or s == "custom" for s in status_list)
                
                if "fake" in status_list and "scam" in status_list:
                    self._json({"ok": False, "error": "Cannot combine fake and scam"}, 400)
                    return
                    
                if ("fake" in status_list or "scam" in status_list) and has_custom_flags:
                    self._json({"ok": False, "error": "Cannot combine fake/scam with custom status"}, 400)
                    return

                if "verified" in status_list and ("fake" in status_list or "scam" in status_list):
                    self._json({"ok": False, "error": "Cannot combine verified with fake/scam"}, 400)
                    return

                cipher = get_cipher()
                encrypted_uid = encrypt_value(cipher, str(uid))
                
                conn = sqlite3.connect(DB_PATH)
                cur = conn.cursor()
                
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS requests (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id TEXT NOT NULL,
                        icon_id TEXT,
                        description TEXT,
                        about_text TEXT,
                        status TEXT NOT NULL,
                        username TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("CREATE INDEX IF NOT EXISTS idx_user_status ON requests(user_id, status)")
                
                cur.execute("DELETE FROM requests WHERE user_id=? AND status='approved'", (encrypted_uid,))
                
                applied = []
                for status in status_list:
                    if status == "custom":
                        icon = int(data.get("custom_icon", 5325536405093384220))
                        desc = data.get("custom_desc", "Verified")
                        is_system = False
                    else:
                        icon = ICONS.get(status, 0)
                        desc = DESCS.get(status, f"Verified: {status}")
                        is_system = status in SYSTEM_FLAGS
                        
                        if status == "rkn":
                            random_part = uuid.uuid4().hex[:8]
                            hash_input = f"{uid}{random_part}VerificationSystemSALT"
                            unique_hash = hashlib.sha256(hash_input.encode()).hexdigest()[:32]
                            desc = f"Регистрация в РКН: https://gosuslugi.ru/snet/{unique_hash}"
                    
                    encrypted_desc = encrypt_value(cipher, desc)
                    encrypted_icon = encrypt_value(cipher, str(icon))
                    encrypted_is_system = encrypt_value(cipher, "1" if is_system else "0")
                    
                    cur.execute(
                        "INSERT INTO requests (user_id, icon_id, description, about_text, status, username) VALUES (?,?,?,?,?,?)",
                        (encrypted_uid, encrypted_icon, encrypted_desc, encrypted_is_system, 'approved', encrypted_uid)
                    )
                    applied.append(status)
                
                conn.commit()
                conn.close()
                
                threading.Thread(target=notify_user, args=(uid, applied), daemon=True).start()
                self._json({"ok": True, "message": f"Статусы установлены: {', '.join(applied)}"})
                
            except json.JSONDecodeError:
                self._json({"ok": False, "error": "Invalid JSON"}, 400)
            except Exception as e:
                logger.error(f"POST error: {e}")
                self._json({"ok": False, "error": "Internal server error"}, 500)

if __name__ == "__main__":
    def cleanup_ratelimit():
        while True:
            time.sleep(300)
            now = time.time()
            for ip in list(rate_limit_cache.keys()):
                rate_limit_cache[ip] = [t for t in rate_limit_cache[ip] if now - t < 60]
                if not rate_limit_cache[ip]:
                    del rate_limit_cache[ip]
    
    threading.Thread(target=cleanup_ratelimit, daemon=True).start()
    
    logger.info("[*] Защищённый сервер верификации v3.0 (Комбинированные статусы) запущен на порту 80")
    HTTPServer(("0.0.0.0", 80), Handler).serve_forever()