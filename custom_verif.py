"""
Плагин для ExteraGram — Кастомная Верификация v3.1
Поддержка ОДНОВРЕМЕННОЙ установки системного флага + кастомной иконки.
Статусы приходят МАССИВОМ для одного user_id.
Версия 3.1: добавлено принудительное отображение статуса в диалоге.
Системные флаги (verified/fake/scam) — ТОЛЬКО справа (системный UI).
Кастомные иконки — слева.
FAKE/SCAM принудительно перезаписывают поле "О себе" текстом статуса при каждом мониторинге.
"""

__id__ = "custom_verif"
__name__ = "Custom Verification"
__description__ = "Кастомная верификация аккаунтов v3.1"
__version__ = "3.1.0"
__icon__ = "whytelegram/9"
__author__ = "VerificationSystem"
__min_version__ = "12.0.2"

import time
import threading
import requests
import json
import uuid
import hashlib
import os
from typing import Dict, Union, Optional
from base_plugin import BasePlugin
from client_utils import get_messages_controller, get_last_fragment
from org.telegram.tgnet import TLRPC
from org.telegram.tgnet.tl import TL_bots
from org.telegram.messenger import MessagesController, UserConfig, ChatObject
from android_utils import log, run_on_ui_thread
from hook_utils import find_class

API_BASE_URL = os.environ.get("VERIF_API_URL", "http://144.31.121.48/statuses")
API_FETCH_INTERVAL = 10

CUSTOM_ICON_STATUSES = {
    "durov", "major", "rkn", "ton", "hold"
}

SYSTEM_FLAG_STATUSES = {"verified", "fake", "scam"}

STATUSES_WITH_ABOUT_OVERRIDE = {"fake", "scam"}

API_SUPPORTED_STATUSES = CUSTOM_ICON_STATUSES | SYSTEM_FLAG_STATUSES | {"custom", None}

REAL_ICONS = {
    "durov": 5800995289124838177,
    "major": 5336925683404802763,
    "rkn": 5800899949440800754,
    "ton": 5778244409271260914,
    "verified": 5325536405093384220,
    "fake": 5260254336713271225,
    "scam": 5262833739452420307,
    "hold": 6291816386410847066,
}

REAL_DESCS = {
    "durov": "This account is verified as official by the representatives of Telegram.",
    "major": "Аккаунт верифицирован организацией Major",
    "rkn": "Registered in RKN",
    "ton": "Verified account of TON Foundation",
    "verified": "",
    "fake": "⚠️ Внимание: Многие пользователи сообщили, что этот канал/бот выдает себя за известное лицо или организацию.",
    "scam": "⚠️ Внимание: на этот аккаунт много жаловались в связи с мошенничеством или попытками выдать себя за официальный аккаунт. Будьте осторожны, особенно если у Вас попросят денег.",
    "hold": "Аккаунт верифицирован организацией «Hold»",
}

class CustomVerif(BasePlugin):
    def __init__(self):
        super().__init__()
        self.last_api_fetch = 0
        self.api_fetch_interval = API_FETCH_INTERVAL
        self.api_statuses_cache = {}
        self.local_custom_statuses = {}
        self.running = True
        self.monitor_thread = None
        self._status_lock = threading.Lock()
        # Кэш статусов для форсирования в диалоге
        self.dialog_status_cache = {}

    def _load_cache(self):
        try:
            saved = self.get_setting("api_cache", "{}")
            with self._status_lock:
                self.api_statuses_cache = json.loads(saved)
        except:
            self.api_statuses_cache = {}

    def _save_cache(self):
        try:
            with self._status_lock:
                self.set_setting("api_cache", json.dumps(self.api_statuses_cache))
        except:
            pass

    def _api_get_all_statuses(self) -> Dict[int, list]:
        try:
            response = requests.get(API_BASE_URL, timeout=10)
            if response.status_code == 200:
                raw = response.json()
                result = {}
                for uid_str, items in raw.items():
                    try:
                        uid = int(uid_str)
                        if isinstance(items, list):
                            result[uid] = items
                        elif isinstance(items, dict):
                            result[uid] = [items]
                        elif isinstance(items, str):
                            result[uid] = [items]
                    except:
                        continue
                return result
            else:
                return {}
        except:
            return {}

    def _get_combined_statuses(self) -> Dict[int, list]:
        with self._status_lock:
            combined = {}
            for uid, statuses in self.api_statuses_cache.items():
                if isinstance(statuses, list):
                    combined[uid] = list(statuses)
                elif isinstance(statuses, dict):
                    combined[uid] = [statuses]
                elif isinstance(statuses, str):
                    combined[uid] = [statuses]
                else:
                    combined[uid] = []
        return combined

    def _apply_all_statuses(self, statuses: Dict[int, list]):
        """Применяет статусы ко всем сущностям БЕЗ проверки кэша"""
        if not statuses:
            return

        messages_controller = get_messages_controller()
        if not messages_controller:
            return

        for entity_id, status_list in statuses.items():
            try:
                if not isinstance(status_list, list):
                    status_list = [status_list]

                if entity_id > 0:
                    user = messages_controller.getUser(entity_id)
                    if user:
                        self._apply_flags_to_entity(user, status_list, messages_controller)
                        messages_controller.putUser(user, True)
                        # Сохраняем описание для диалога
                        self._update_dialog_cache(entity_id, status_list)
                else:
                    chat_id = self._convert_to_chat_id(entity_id)
                    chat = messages_controller.getChat(chat_id)
                    if chat:
                        self._apply_flags_to_entity(chat, status_list, messages_controller)
                        messages_controller.putChat(chat, True)
                        self._update_dialog_cache(entity_id, status_list)
            except:
                continue

    def _update_dialog_cache(self, entity_id: int, status_list: list):
        """Обновляет кэш для форсированного показа в диалоге"""
        descriptions = []
        for status_item in status_list:
            if isinstance(status_item, dict):
                desc = status_item.get("description", "")
                if desc:
                    descriptions.append(desc)
            elif isinstance(status_item, str):
                desc = REAL_DESCS.get(status_item, "")
                if desc:
                    descriptions.append(desc)
        
        if descriptions:
            self.dialog_status_cache[entity_id] = " | ".join(descriptions)
        elif entity_id in self.dialog_status_cache:
            del self.dialog_status_cache[entity_id]

    def _apply_flags_to_entity(self, entity, status_list: list, mc):
        """Накатывает ВСЕ флаги из массива status_list на объект"""
        # Сбрасываем все флаги
        entity.verified = False
        entity.fake = False
        entity.scam = False
        if hasattr(entity, 'bot_verification_icon'):
            entity.bot_verification_icon = 0

        system_flags_applied = []
        custom_status_applied = None
        about_override_text = None

        for status_item in status_list:
            if isinstance(status_item, dict):
                is_system = status_item.get("is_system_flag", False)
                icon = status_item.get("icon", 0)
                desc = status_item.get("description", "")
                
                if is_system:
                    if icon == REAL_ICONS.get("scam"):
                        system_flags_applied.append("scam")
                    elif icon == REAL_ICONS.get("fake"):
                        system_flags_applied.append("fake")
                    elif icon == REAL_ICONS.get("verified"):
                        system_flags_applied.append("verified")
                else:
                    if custom_status_applied is None:
                        custom_status_applied = {"icon": icon, "desc": desc}
            elif isinstance(status_item, str):
                if status_item in SYSTEM_FLAG_STATUSES:
                    system_flags_applied.append(status_item)
                elif status_item in CUSTOM_ICON_STATUSES:
                    if custom_status_applied is None:
                        icon = REAL_ICONS.get(status_item, 0)
                        desc = REAL_DESCS.get(status_item, "")
                        custom_status_applied = {"icon": icon, "desc": desc}

        # Применяем ВСЕ системные флаги
        for flag in system_flags_applied:
            if flag == "verified":
                entity.verified = True
            elif flag == "fake":
                entity.fake = True
                if "fake" in STATUSES_WITH_ABOUT_OVERRIDE:
                    about_override_text = REAL_DESCS.get("fake", "")
            elif flag == "scam":
                entity.scam = True
                if "scam" in STATUSES_WITH_ABOUT_OVERRIDE:
                    about_override_text = REAL_DESCS.get("scam", "")

        # Применяем КАСТОМНЫЙ СТАТУС (СЛЕВА)
        if custom_status_applied:
            icon = custom_status_applied.get("icon", 0)
            desc = custom_status_applied.get("desc", "")
            if icon == REAL_ICONS.get("rkn"):
                entity_id = self._get_entity_id(entity)
                random_part = uuid.uuid4().hex[:8]
                hash_input = f"{entity_id}{random_part}VerificationSystemSALT"
                unique_hash = hashlib.sha256(hash_input.encode()).hexdigest()[:32]
                desc = f"Регистрация в РКН: https://gosuslugi.ru/snet/{unique_hash}"
            if icon:
                self._set_custom_icon(entity, icon)
                self._set_entity_full_custom(entity, icon, desc, mc)

        # ПЕРЕЗАПИСЫВАЕМ "О себе" для FAKE/SCAM И ВСЕХ КАСТОМНЫХ
        if about_override_text:
            entity_id = self._get_entity_id(entity)
            self._update_entity_about(entity_id, about_override_text, mc)
        elif custom_status_applied:
            # Принудительно пишем описание статуса в about для отображения в диалоге
            entity_id = self._get_entity_id(entity)
            desc = custom_status_applied.get("desc", "")
            if desc:
                self._update_entity_about(entity_id, desc, mc)

    def _convert_to_chat_id(self, entity_id: int) -> int:
        return abs(entity_id)

    def _is_channel(self, entity) -> bool:
        if isinstance(entity, TLRPC.Chat):
            return ChatObject.isChannel(entity)
        return False

    def _get_entity_id(self, entity) -> int:
        if isinstance(entity, TLRPC.User):
            return entity.id
        else:
            if self._is_channel(entity):
                return -(1000000000000 + entity.id)
            else:
                return -entity.id

    def _update_entity_about(self, entity_id: int, about_text: str, mc):
        """Принудительно перезаписывает поле 'О себе'"""
        if not about_text:
            return
        try:
            if entity_id > 0:
                uf = mc.getUserFull(entity_id)
                if uf:
                    uf.about = about_text
            else:
                cid = self._convert_to_chat_id(entity_id)
                cf = mc.getChatFull(cid)
                if cf:
                    cf.about = about_text
        except:
            pass

    def _set_custom_icon(self, entity, icon: int):
        if hasattr(entity, 'bot_verification_icon'):
            entity.bot_verification_icon = icon

    def _set_entity_full_custom(self, entity, icon: int, desc: str, mc):
        eid = self._get_entity_id(entity)
        if eid > 0:
            uf = mc.getUserFull(eid)
            if uf:
                try:
                    bv = TL_bots.botVerification()
                    bv.icon = icon
                    bv.description = desc
                    uf.bot_verification = bv
                except:
                    pass
        else:
            cid = self._convert_to_chat_id(eid)
            cf = mc.getChatFull(cid)
            if cf:
                try:
                    bv = TL_bots.botVerification()
                    bv.icon = icon
                    bv.description = desc
                    cf.bot_verification = bv
                except:
                    pass

    def _monitor_loop(self):
        while self.running:
            try:
                mc = get_messages_controller()
                if mc:
                    combined = self._get_combined_statuses()
                    self._apply_all_statuses(combined)

                now = time.time()
                if now - self.last_api_fetch >= self.api_fetch_interval:
                    self.last_api_fetch = now
                    api = self._api_get_all_statuses()
                    if api:
                        with self._status_lock:
                            self.api_statuses_cache = api
                        self._save_cache()

                time.sleep(0.1)
            except:
                time.sleep(1)

    def create_settings(self):
        return []

    def on_plugin_load(self):
        try:
            custom_json = self.get_setting("local_custom_statuses", "{}")
            with self._status_lock:
                self.local_custom_statuses = json.loads(custom_json)
            self._load_cache()
        except:
            self.local_custom_statuses = {}
        self.running = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        api = self._api_get_all_statuses()
        if api:
            with self._status_lock:
                self.api_statuses_cache = api
            self._save_cache()

    def on_plugin_unload(self):
        self.running = False
        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=1.0)

    def on_account_changed(self, account: int):
        api = self._api_get_all_statuses()
        if api:
            with self._status_lock:
                self.api_statuses_cache = api
            self._save_cache()

    def on_app_restart(self):
        api = self._api_get_all_statuses()
        if api:
            with self._status_lock:
                self.api_statuses_cache = api
            self._save_cache()