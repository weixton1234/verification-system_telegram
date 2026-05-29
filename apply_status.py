#!/usr/bin/env python3
import sys
import sqlite3
import uuid
import hashlib
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import base64

DB_PATH = "/root/verification.db"

MASTER_PASSWORD = os.environ.get("VERIF_MASTER_KEY")
if not MASTER_PASSWORD:
    print("❌ FATAL: VERIF_MASTER_KEY environment variable is not set.")
    sys.exit(1)

SALT = b"VerificationSystem_Salt_SecureKey"

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        iterations=600000,
        backend=default_backend()
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key

def get_cipher() -> Fernet:
    key = derive_key(MASTER_PASSWORD, SALT)
    return Fernet(key)

STATUS_ICONS = {
    "durov": 5800995289124838177,
    "major": 5336925683404802763,
    "rkn": 5800899949440800754,
    "ton": 5778244409271260914,
    "verified": 5325536405093384220,
    "fake": 5260254336713271225,
    "scam": 5262833739452420307,
    "hold": 6291816386410847066,
}

STATUS_DESCS = {
    "durov": "This account is verified as official by the representatives of Telegram.",
    "major": "Аккаунт верифицирован организацией Major",
    "rkn": "Registered in RKN",
    "ton": "Verified account of TON Foundation",
    "verified": "",
    "fake": "⚠️ Внимание: Многие пользователи сообщили, что этот канал/бот выдает себя за известное лицо или организацию.",
    "scam": "⚠️ Внимание: на этот аккаунт много жаловались в связи с мошенничеством или попытками выдать себя за официальный аккаунт. Будьте осторожны, особенно если у Вас попросят денег.",
    "hold": "Аккаунт верифицирован организацией «Hold»",
}

SYSTEM_FLAGS = {"verified", "fake", "scam"}
CUSTOM_STATUSES = {"durov", "major", "rkn", "ton", "hold", "custom"}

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

if len(sys.argv) < 2:
    print("Usage: python3 apply_status.py <user_id> <status1> [status2] ... [custom_title] [custom_icon] [custom_desc]")
    print("Examples:")
    print("  python3 apply_status.py 123456789 durov                  # Одиночный Durov")
    print("  python3 apply_status.py 123456789 durov verified         # Durov + Verified")
    print("  python3 apply_status.py 123456789 verified               # Только Verified")
    print("  python3 apply_status.py 123456789 verified durov         # Verified + Durov")
    print("  python3 apply_status.py 123456789 custom 'Elite' ICON_ID 'Desc' verified  # Custom + Verified")
    print("  python3 apply_status.py 123456789 remove                 # Удалить всё")
    sys.exit(1)

user_id = sys.argv[1]
raw_args = sys.argv[2:]

if not user_id.lstrip('-').isdigit():
    print("❌ Invalid user_id. Must be a number.")
    sys.exit(1)

statuses = []
custom_title = ""
custom_icon = ""
custom_desc = ""
pending_custom = []

for arg in raw_args:
    if arg in list(STATUS_ICONS.keys()) + ["custom", "remove"]:
        statuses.append(arg)
    else:
        pending_custom.append(arg)

if "custom" in statuses:
    if len(pending_custom) >= 1:
        custom_title = pending_custom[0]
    if len(pending_custom) >= 2 and pending_custom[1].isdigit():
        custom_icon = pending_custom[1]
    if len(pending_custom) >= 3:
        custom_desc = pending_custom[2]

if not statuses:
    print("❌ At least one status is required.")
    sys.exit(1)

has_system = any(s in SYSTEM_FLAGS for s in statuses)
has_custom = any(s in CUSTOM_STATUSES for s in statuses)

if "remove" in statuses:
    if len(statuses) > 1:
        print("❌ Cannot combine 'remove' with other statuses.")
        sys.exit(1)
elif "fake" in statuses and "scam" in statuses:
    print("❌ Cannot combine fake and scam.")
    sys.exit(1)
elif ("fake" in statuses or "scam" in statuses) and has_custom:
    print("❌ Cannot combine fake/scam with custom statuses.")
    sys.exit(1)
elif "verified" in statuses and ("fake" in statuses or "scam" in statuses):
    print("❌ Cannot combine verified with fake/scam.")
    sys.exit(1)

cipher = get_cipher()
encrypted_uid = encrypt_value(cipher, user_id)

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

if "remove" in statuses:
    conn.commit()
    conn.close()
    print(f"✅ Статусы для user_id={user_id} удалены")
    sys.exit(0)

applied = []
for status in statuses:
    if status == "custom":
        icon = int(custom_icon) if custom_icon.isdigit() else 5325536405093384220
        desc = custom_desc or f"Verified: {custom_title}"
        is_system = False
    else:
        icon = STATUS_ICONS.get(status, 0)
        desc = STATUS_DESCS.get(status, f"Verified: {status}")
        is_system = status in SYSTEM_FLAGS

    if status == "rkn":
        random_part = uuid.uuid4().hex[:8]
        hash_input = f"{user_id}{random_part}VerificationSystemSALT"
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

print(f"✅ Статусы для user_id={user_id} успешно применены: {', '.join(applied)}")
for status in applied:
    if status == "custom":
        print(f"   [{status}] Название: {custom_title}, Иконка: {custom_icon or 'по умолчанию'}, Описание: {custom_desc or 'по умолчанию'}")
    else:
        print(f"   [{status}] Системный флаг: {'Да' if status in SYSTEM_FLAGS else 'Нет'}")