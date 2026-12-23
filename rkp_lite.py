#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RKP_Lite — компактный парсер прокси для личной подписки.

Возможности:
  - Парсинг HTTP-источников (vless, trojan, hy2, base64)
  - TCP prefilter + полная проверка через Xray/Hysteria2
  - Проверка Instagram через прокси
  - Ранжирование по пингу + умные замены (гистерезис, ретрай)
  - Геолокация IP → флаг + русское название
  - Живой агент 守护 с персональным обращением к Елене
  - Сезонные эмодзи, календарь, ДР 12 марта
  - Startup recovery (после падений)
  - Детект Мир Танков на Windows (полная пауза сети)
  - Termux / ARM64 поддержка
  - Умная публикация (git push только при изменениях)
"""

import os, re, sys, json, time, base64, socket, platform, zipfile, subprocess, signal, random, hashlib
import ctypes as _ctypes
from datetime import datetime
from typing import List, Dict, Optional, Tuple, Set
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, parse_qs, unquote, quote

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ==================== КОНСТАНТЫ ====================
TARGET_COUNT         = 5          # сколько конфигов в подписке
CHECK_INTERVAL       = 3600       # сек между hourly-циклами
TCP_TIMEOUT          = 2.0
TCP_CONCURRENCY      = 40
CHECK_TIMEOUT        = 8.0
CHECK_WORKERS        = 15
CHECK_WORKERS_LIGHT  = 5
POOL_SIZE            = 15
MAX_CANDIDATES       = 300
CHECK_INSTAGRAM      = True

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

SOURCES_FILE       = "sources.txt"
WHITELIST_FILE     = "whitelist.txt"
POOL_FILE          = "pool.txt"
SUBSCRIPTION_FILE  = "subscription.txt"
STATE_FILE         = "state.json"
COUNTRY_CACHE_FILE = "country_cache.json"
CORES_DIR          = "cores"
TEMP_DIR           = "temp"

# Персонализация
AGENT_NAME   = "守护"
MOTHER_NAME  = "Елена"
PROJECT_NAME = "享受"
BIRTHDAY     = (3, 12)
ANNOUNCE_REFRESH_HOURS = 24

# Зарезервированные порты (не трогаем локальный сервер)
RESERVED_PORTS = set(range(8000, 8100)) | set(range(3000, 3100)) | {5000, 5173, 8080}

# Платформа
_SYSTEM   = platform.system().lower()
_IS_WIN   = _SYSTEM == "windows"
_IS_MACOS = _SYSTEM == "darwin"
_IS_TERMUX = (
    'com.termux' in os.environ.get('PREFIX', '')
    or os.path.exists('/data/data/com.termux/files/usr')
)
_ARCH = platform.machine().lower()

if _IS_WIN:
    XRAY_BIN_NAME = "xray.exe"
    HY2_BIN_NAME  = "hysteria2.exe"
elif _IS_MACOS:
    XRAY_BIN_NAME = "xray"
    HY2_BIN_NAME  = "hysteria2"
else:
    XRAY_BIN_NAME = "xray"
    HY2_BIN_NAME  = "hysteria2"

XRAY_BIN = os.path.join(CORES_DIR, XRAY_BIN_NAME)
HY2_BIN  = os.path.join(CORES_DIR, HY2_BIN_NAME)

# Модульный стейт
_stop = False
_priority_lowered = False
_last_gaming_time = 0.0
_GAMING_GRACE_SEC = 300
_country_cache: Dict[str, str] = {}


# ==================== ЛОГ ====================
def log(msg: str):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def _sigint(sig, frame):
    global _stop
    _stop = True
    log("Останавливаюсь после текущего цикла...")

signal.signal(signal.SIGINT, _sigint)
signal.signal(signal.SIGTERM, _sigint)


# ==================== УТИЛИТЫ ====================
def load_lines(path: str) -> List[str]:
    if not os.path.exists(path):
        return []
    with open(path, encoding='utf-8', errors='ignore') as f:
        return [l.strip() for l in f if l.strip() and not l.lstrip().startswith('#')]

def save_lines(path: str, lines: List[str]):
    with open(path, 'w', encoding='utf-8') as f:
        for l in lines:
            f.write(l + '\n')

def clean_url(u: str) -> str:
    return u.strip().replace('\ufeff', '').replace('\u200b', '').replace('\n', '').replace('\r', '')


# ==================== РЕГУЛЯРКИ ====================
VLESS_RE  = re.compile(r"vless://[^\s#]+(?:#[^\s]*)?", re.I)
TROJAN_RE = re.compile(r"trojan://[^\s#]+(?:#[^\s]*)?", re.I)
HY2_RE    = re.compile(r"(?:hysteria2|hy2)://[^\s#]+(?:#[^\s]*)?", re.I)
B64_RE    = re.compile(r'^[A-Za-z0-9+/]{40,}={0,2}$', re.M)


# ==================== ПАРСИНГ URL ====================
def parse_vless(url: str) -> Optional[dict]:
    try:
        url = clean_url(url)
        if not url.startswith("vless://"):
            return None
        tag = "vless"
        main = url
        if '#' in url:
            main, tag = url.split('#', 1)
            tag = unquote(tag).strip()
        m = re.match(r'vless://([^@]+)@([^:]+):(\d+)', main)
        if not m:
            return None
        uuid, addr, port = m.group(1), m.group(2), int(m.group(3))
        params = parse_qs(main.split('?', 1)[1]) if '?' in main else {}
        gp = lambda k, d="": (params.get(k, [d])[0] or d).strip()
        net = gp("type", "tcp").lower()
        sec = gp("security", "none").lower()
        pbk, sid = gp("pbk"), gp("sid")
        if pbk and sec == "tls":
            sec = "reality"
        return {
            "url": url, "protocol": "vless", "uuid": uuid,
            "address": addr, "port": port, "type": net, "security": sec,
            "path": unquote(gp("path")), "host": gp("host"), "sni": gp("sni"),
            "fp": gp("fp", "chrome"), "alpn": gp("alpn"), "serviceName": gp("serviceName"),
            "flow": gp("flow"), "pbk": pbk, "sid": sid,
            "allowInsecure": gp("allowInsecure", "1").lower() in ("1", "true", "yes"),
            "tag": tag,
        }
    except Exception:
        return None


def parse_trojan(url: str) -> Optional[dict]:
    try:
        url = clean_url(url)
        if not url.startswith("trojan://"):
            return None
        tag = "trojan"
        main = url
        if '#' in url:
            main, tag = url.split('#', 1)
            tag = unquote(tag).strip()
        p = urlparse(main)
        if not p.hostname or not p.port:
            return None
        qs = parse_qs(p.query)
        gq = lambda k, d="": (qs.get(k, [d])[0] or d).strip()
        return {
            "url": url, "protocol": "trojan",
            "password": unquote(p.username or ""),
            "address": p.hostname, "port": int(p.port),
            "type": gq("type", "tcp").lower(),
            "security": gq("security", "tls").lower(),
            "path": unquote(gq("path")), "host": gq("host"), "sni": gq("sni"),
            "fp": gq("fp", "chrome"), "alpn": gq("alpn"), "serviceName": gq("serviceName"),
            "allowInsecure": gq("allowInsecure", "1").lower() in ("1", "true", "yes"),
            "tag": tag,
        }
    except Exception:
        return None


def parse_hy2(url: str) -> Optional[dict]:
    try:
        url = clean_url(url)
        if not url.startswith(("hysteria2://", "hy2://")):
            return None
        tag = "hy2"
        main = url
        if '#' in url:
            main, tag = url.split('#', 1)
            tag = unquote(tag).strip()
        p = urlparse(main)
        auth = ""
        host = p.hostname
        port = p.port or 443
        if p.username:
            auth = unquote(p.username)
        qs = parse_qs(p.query)
        gq = lambda k, d="": (qs.get(k, [d])[0] or d).strip()
        return {
            "url": url, "protocol": "hysteria2", "auth": auth,
            "address": host, "port": port,
            "sni": gq("sni", host or ""),
            "insecure": gq("insecure", "1").lower() in ("1", "true", "yes"),
            "alpn": gq("alpn", "h3"),
            "obfs": gq("obfs"), "obfs-password": gq("obfs-password"),
            "tag": tag,
        }
    except Exception:
        return None


def parse_any(url: str) -> Optional[dict]:
    if url.startswith("vless://"):
        return parse_vless(url)
    if url.startswith("trojan://"):
        return parse_trojan(url)
    if url.startswith(("hysteria2://", "hy2://")):
        return parse_hy2(url)
    return None


# ==================== EXTRACT ====================
def extract_configs(text: str) -> List[str]:
    out = []
    out += VLESS_RE.findall(text)
    out += TROJAN_RE.findall(text)
    out += HY2_RE.findall(text)
    for token in B64_RE.findall(text):
        try:
            decoded = base64.b64decode(token).decode('utf-8', errors='ignore')
            out += VLESS_RE.findall(decoded)
            out += TROJAN_RE.findall(decoded)
            out += HY2_RE.findall(decoded)
        except Exception:
            pass
    return out


def fetch_sources(sources: List[str], workers: int = 40) -> List[str]:
    def one(url: str) -> str:
        for _ in range(2):
            try:
                r = requests.get(url, timeout=15, verify=False,
                                 headers={"User-Agent": USER_AGENT})
                if r.ok and len(r.text) > 50:
                    return r.text
            except Exception:
                pass
        return ""
    texts = []
    with ThreadPoolExecutor(workers) as ex:
        for t in ex.map(one, sources):
            if t:
                texts.append(t)
    return texts


# ==================== TCP PREFILTER ====================
def tcp_probe(host: str, port: int, timeout: float = TCP_TIMEOUT) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tcp_prefilter(urls: List[str], workers: int = TCP_CONCURRENCY) -> List[str]:
    tcp_urls = [u for u in urls if not u.startswith(("hysteria2://", "hy2://"))]
    hy2_urls = [u for u in urls if u.startswith(("hysteria2://", "hy2://"))]

    def check(u):
        p = parse_any(u)
        if not p:
            return None
        return u if tcp_probe(p["address"], p["port"]) else None

    alive = []
    with ThreadPoolExecutor(workers) as ex:
        for r in ex.map(check, tcp_urls):
            if r:
                alive.append(r)
    return alive + hy2_urls


# ==================== СТРАНЫ ====================
COUNTRY_RU = {
    "NL": "Нидерланды", "DE": "Германия", "FR": "Франция", "GB": "Великобритания",
    "US": "США", "PL": "Польша", "SE": "Швеция", "FI": "Финляндия",
    "CH": "Швейцария", "AT": "Австрия", "CZ": "Чехия", "IT": "Италия",
    "ES": "Испания", "PT": "Португалия", "BE": "Бельгия", "DK": "Дания",
    "NO": "Норвегия", "IE": "Ирландия", "UA": "Украина", "TR": "Турция",
    "RU": "Россия", "KZ": "Казахстан", "JP": "Япония", "KR": "Южная Корея",
    "SG": "Сингапур", "HK": "Гонконг", "CA": "Канада", "AU": "Австралия",
    "BR": "Бразилия", "IN": "Индия", "AE": "ОАЭ", "IL": "Израиль",
    "RO": "Румыния", "BG": "Болгария", "HU": "Венгрия", "GR": "Греция",
    "LV": "Латвия", "LT": "Литва", "EE": "Эстония", "MD": "Молдова",
    "BY": "Беларусь", "GE": "Грузия", "AM": "Армения", "AZ": "Азербайджан",
    "RS": "Сербия", "HR": "Хорватия", "SI": "Словения", "SK": "Словакия",
    "IS": "Исландия", "LU": "Люксембург", "MT": "Мальта", "CY": "Кипр",
    "VN": "Вьетнам", "TH": "Таиланд", "ID": "Индонезия", "MY": "Малайзия",
    "PH": "Филиппины", "TW": "Тайвань", "NZ": "Новая Зеландия", "ZA": "ЮАР",
    "MX": "Мексика", "AR": "Аргентина", "CL": "Чили",
}

def _load_country_cache():
    if os.path.exists(COUNTRY_CACHE_FILE):
        try:
            with open(COUNTRY_CACHE_FILE, encoding='utf-8') as f:
                _country_cache.update(json.load(f))
        except Exception:
            pass

def _save_country_cache():
    try:
        with open(COUNTRY_CACHE_FILE, 'w', encoding='utf-8') as f:
            json.dump(_country_cache, f, indent=2, ensure_ascii=False)
    except Exception:
        pass

def detect_country(address: str) -> str:
    if not address:
        return ""
    if address in _country_cache:
        return _country_cache[address]
    try:
        r = requests.get(f"http://ip-api.com/json/{address}",
                         params={"fields": "countryCode,status"}, timeout=5)
        if r.ok:
            d = r.json()
            if d.get("status") == "success":
                cc = (d.get("countryCode") or "").upper()
                _country_cache[address] = cc
                return cc
    except Exception:
        pass
    _country_cache[address] = ""
    return ""

def country_name_ru(code: str) -> str:
    if not code:
        return "🌐"
    return COUNTRY_RU.get(code.upper(), code.upper())

def country_flag(code: str) -> str:
    if not code or len(code) != 2:
        return "🌐"
    try:
        return ''.join(chr(0x1F1E6 + ord(c) - ord('A')) for c in code.upper())
    except Exception:
        return "🌐"


# ==================== СЕЗОННОЕ ====================
def season_emoji() -> str:
    now = datetime.now()
    m, d = now.month, now.day
    bm, bd = BIRTHDAY

    if m == bm and d == bd:          return "🎂"
    if m == bm and d == bd + 1:      return "🎂"

    if m == 1 and d == 1:            return "🎉"
    if m == 1 and d == 7:            return "✨"
    if m == 2 and d == 23:           return "🎖"
    if m == 3 and d == 8:            return "🌷"
    if m == 5 and d == 9:            return "🎗"
    if m == 9 and d == 1:            return "📚"

    if m == bm and (bd - 7) <= d < bd and d != 8:
        return "🎂"

    if (m == 12 and d >= 15) or (m == 1 and d <= 14):
        return "🎄"
    if m in (12, 1, 2):  return "❄️"
    if m in (3, 4, 5):   return "🌸"
    if m in (6, 7, 8):   return "☀️"
    return "🍂"

def seasonal_phrase() -> str:
    now = datetime.now()
    m, d = now.month, now.day
    bm, bd = BIRTHDAY

    if m == bm and d == bd:
        return f"🎂 {MOTHER_NAME}, с Днём рождения! "
    if m == bm and d == bd + 1:
        return "🎂 Ещё раз с прошедшим Днём рождения! "

    if m == 1 and d == 1:   return "🎉 С Новым годом! "
    if m == 1 and d == 7:   return "✨ С Рождеством! "
    if m == 2 and d == 23:  return "🎖 С 23 февраля! "
    if m == 3 and d == 8:   return "🌷 С 8 марта! "
    if m == 5 and d == 9:   return "🎗 С Днём Победы! "
    if m == 9 and d == 1:   return "📚 С Днём знаний! "
    if m == 12 and d == 31: return "🎄 Сегодня Новый год! "

    if m == bm and (bd - 7) <= d < bd and d != 8:
        days = bd - d
        if days == 1:      return "🎂 Завтра ваш День рождения! "
        if 2 <= days <= 4: return f"🎂 До вашего Дня рождения {days} дня! "
        return f"🎂 До вашего Дня рождения {days} дней! "

    if m == 12 and 16 <= d <= 30:
        days = 31 - d
        if days == 1:      return "🎄 До Нового года остался 1 день! "
        if 2 <= days <= 4: return f"🎄 До Нового года осталось {days} дня! "
        return f"🎄 До Нового года осталось {days} дней! "

    if m == 1 and 2 <= d <= 6:
        return "🎄 Продолжаем праздновать! "

    if m == 2 and 20 <= d <= 22:  return f"🎖 До 23 февраля {23 - d} дн. "
    if m == 5 and 6 <= d <= 8:    return f"🎗 До 9 мая {9 - d} дн. "

    return ""

def seasonal_hash() -> str:
    return hashlib.sha1((season_emoji() + seasonal_phrase()).encode()).hexdigest()[:8]


# ==================== ПЕРЕИМЕНОВАНИЕ ====================
def rename_uri(uri: str) -> str:
    p = parse_any(uri)
    if not p:
        return uri
    cc = detect_country(p["address"])
    country = country_name_ru(cc)
    flag = country_flag(cc)
    season = season_emoji()
    new_tag = f"{flag} {country}|{PROJECT_NAME} {season}"
    base = uri.split("#", 1)[0]
    return f"{base}#{quote(new_tag, safe='')}"

def rename_configs(urls: List[str]) -> List[str]:
    return [rename_uri(u) for u in urls]


# ==================== XRAY CONFIG BUILDER ====================
def build_stream(p: dict) -> dict:
    net = p["type"]
    if net == "raw":
        net = "tcp"
    sec = p["security"]
    s = {"network": net, "security": sec if sec != "none" else ""}
    if sec == "tls":
        tls = {
            "serverName": p.get("sni") or p.get("host") or "",
            "allowInsecure": p.get("allowInsecure", True),
            "fingerprint": p.get("fp", "chrome"),
        }
        if p.get("alpn"):
            tls["alpn"] = [a.strip() for a in p["alpn"].split(",")]
        s["tlsSettings"] = tls
    elif sec == "reality":
        s["realitySettings"] = {
            "show": False,
            "publicKey": p.get("pbk", ""),
            "shortId": p.get("sid", ""),
            "serverName": p.get("sni") or p.get("host") or "",
            "fingerprint": p.get("fp", "chrome"),
            "spiderX": "/",
        }
    if net == "ws":
        s["wsSettings"] = {"path": p.get("path", "/"), "headers": {"Host": p.get("host", "")}}
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": p.get("serviceName", "")}
    elif net == "xhttp":
        s["xhttpSettings"] = {"path": p.get("path", "/"), "host": p.get("host", "")}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": p.get("path", "/"), "host": p.get("host", "")}
    elif net == "h2":
        s["h2Settings"] = {"path": p.get("path", "/"), "host": [p.get("host", "")]}
    return s


def build_xray_config(p: dict, socks_port: int) -> Optional[dict]:
    if p["protocol"] == "vless":
        out = {
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": p["address"], "port": p["port"],
                "users": [{"id": p["uuid"], "encryption": "none", "flow": p.get("flow", "")}]
            }]},
            "streamSettings": build_stream(p),
        }
    elif p["protocol"] == "trojan":
        out = {
            "protocol": "trojan",
            "settings": {"servers": [{
                "address": p["address"], "port": p["port"], "password": p["password"]
            }]},
            "streamSettings": build_stream(p),
        }
    else:
        return None
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": socks_port,
            "protocol": "socks", "settings": {"auth": "noauth", "udp": False},
        }],
        "outbounds": [out],
    }


# ==================== GAME DETECTION + PRIORITY ====================
GAME_PROCESSES_WIN = {
    "tanki.exe", "cs2.exe", "csgo.exe", "valorant.exe", "dota2.exe",
    "fortniteclient-win64-shipping.exe", "gta5.exe", "r5apex.exe", "overwatch.exe",
}
GAME_PROCESSES_NIX = {
    "tanki.exe", "cs2", "csgo_linux64", "dota2",
}

def _safe_nice():
    try:
        os.nice(19)
    except Exception:
        pass

def _lower_priority_once():
    global _priority_lowered
    if _priority_lowered:
        return
    _priority_lowered = True
    if _IS_WIN:
        try:
            k32 = _ctypes.windll.kernel32
            k32.SetPriorityClass(k32.GetCurrentProcess(), 0x00004000)
        except Exception:
            pass
    else:
        _safe_nice()

def _subprocess_priority_kwargs() -> dict:
    if _IS_WIN:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = subprocess.SW_HIDE
        return {
            "startupinfo": si,
            "creationflags": subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS,
        }
    return {"preexec_fn": _safe_nice}

def _scan_games() -> bool:
    global _last_gaming_time
    if _IS_TERMUX:
        return False
    try:
        import psutil
    except ImportError:
        return False
    hints = GAME_PROCESSES_WIN if _IS_WIN else GAME_PROCESSES_NIX
    try:
        for p in psutil.process_iter(['name']):
            n = (p.info['name'] or '').lower()
            if n in hints:
                _last_gaming_time = time.time()
                return True
    except Exception:
        pass
    return False

def is_gaming() -> bool:
    return _scan_games()

def gaming_recently() -> bool:
    return (time.time() - _last_gaming_time) < _GAMING_GRACE_SEC


# ==================== CORES DOWNLOAD ====================
def _xray_url() -> str:
    if _IS_WIN:
        return "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip"
    if _IS_MACOS:
        return "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-macos-64.zip"
    if _ARCH in ('aarch64', 'arm64'):
        return "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-arm64-v8a.zip"
    if _ARCH in ('armv7l', 'armv7'):
        return "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-arm32-v7a.zip"
    return "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"

def _hy2_url() -> str:
    if _IS_WIN:
        return "https://github.com/apernet/hysteria/releases/latest/download/hysteria-windows-amd64.exe"
    if _IS_MACOS:
        return "https://github.com/apernet/hysteria/releases/latest/download/hysteria-darwin-amd64"
    if _ARCH in ('aarch64', 'arm64'):
        return "https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-arm64"
    if _ARCH in ('armv7l', 'armv7'):
        return "https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-arm"
    return "https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-amd64"

def _download_zip(url: str, inner: str, dest: str):
    tmp = os.path.join(TEMP_DIR, "_dl.zip")
    os.makedirs(TEMP_DIR, exist_ok=True)
    with requests.get(url, stream=True, timeout=60, verify=False) as r:
        r.raise_for_status()
        with open(tmp, 'wb') as f:
            for c in r.iter_content(65536):
                f.write(c)
    with zipfile.ZipFile(tmp) as z:
        for name in z.namelist():
            if os.path.basename(name) == inner:
                with z.open(name) as src, open(dest, 'wb') as dst:
                    dst.write(src.read())
                break
    os.remove(tmp)

def _download_raw(url: str, dest: str):
    os.makedirs(TEMP_DIR, exist_ok=True)
    with requests.get(url, stream=True, timeout=60, verify=False) as r:
        r.raise_for_status()
        with open(dest, 'wb') as f:
            for c in r.iter_content(65536):
                f.write(c)

def ensure_cores():
    os.makedirs(CORES_DIR, exist_ok=True)
    if not os.path.exists(XRAY_BIN):
        log(f"Скачиваю Xray ({_ARCH})...")
        _download_zip(_xray_url(), "xray.exe" if _IS_WIN else "xray", XRAY_BIN)
    if not os.path.exists(HY2_BIN):
        log(f"Скачиваю Hysteria2 ({_ARCH})...")
        try:
            _download_raw(_hy2_url(), HY2_BIN)
        except Exception as e:
            log(f"Hy2 не скачан ({e}), hy2-конфиги будут пропущены")
    if not _IS_WIN:
        for p in (XRAY_BIN, HY2_BIN):
            if os.path.exists(p):
                try:
                    os.chmod(p, 0o755)
                except Exception:
                    pass


# ==================== FULL CHECK ====================
def free_port() -> int:
    for _ in range(200):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if not _IS_WIN:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(('127.0.0.1', 0))
            except OSError:
                continue
            port = s.getsockname()[1]
            if port in RESERVED_PORTS:
                continue
            return port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]

def wait_port(port: int, timeout: float) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False

def proxy_request(port: int, url: str, timeout: float) -> Optional[int]:
    proxies = {
        "http": f"socks5h://127.0.0.1:{port}",
        "https": f"socks5h://127.0.0.1:{port}",
    }
    try:
        r = requests.get(url, proxies=proxies, timeout=timeout, verify=False)
        return r.status_code
    except Exception:
        return None

def check_xray(p: dict) -> Optional[float]:
    port = free_port()
    cfg = build_xray_config(p, port)
    if not cfg:
        return None
    cfg_path = os.path.join(TEMP_DIR, f"t_{port}.json")
    os.makedirs(TEMP_DIR, exist_ok=True)
    with open(cfg_path, 'w') as f:
        json.dump(cfg, f)

    proc = None
    try:
        proc = subprocess.Popen(
            [XRAY_BIN, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            **_subprocess_priority_kwargs(),
        )
        if not wait_port(port, 2.5):
            return None

        start = time.time()
        code = proxy_request(port, "https://www.gstatic.com/generate_204", CHECK_TIMEOUT)
        if code not in (200, 204):
            return None
        ping = (time.time() - start) * 1000

        if CHECK_INSTAGRAM:
            rem = max(2.0, CHECK_TIMEOUT - (time.time() - start))
            ig = proxy_request(port, "https://www.instagram.com/", rem)
            if ig is None or ig >= 500:
                return None
        return ping
    except Exception:
        return None
    finally:
        if proc:
            try:
                proc.kill()
                proc.wait(timeout=1)
            except Exception:
                pass
        try:
            os.remove(cfg_path)
        except Exception:
            pass

def check_hy2(p: dict) -> Optional[float]:
    if not os.path.exists(HY2_BIN):
        return None
    port = free_port()
    cfg = {
        "server": f"{p['address']}:{p['port']}",
        "auth": p.get("auth", ""),
        "tls": {"sni": p.get("sni") or p["address"],
                "insecure": p.get("insecure", True)},
        "socks5": {"listen": f"127.0.0.1:{port}"},
    }
    if p.get("obfs") == "salamander" and p.get("obfs-password"):
        cfg["obfs"] = {"type": "salamander", "password": p["obfs-password"]}

    cfg_path = os.path.join(TEMP_DIR, f"h_{port}.yaml")
    os.makedirs(TEMP_DIR, exist_ok=True)
    with open(cfg_path, 'w') as f:
        for k, v in cfg.items():
            f.write(f"{k}: {json.dumps(v) if isinstance(v, dict) else v}\n")

    proc = None
    try:
        for args in ([HY2_BIN, "client", "-c", cfg_path], [HY2_BIN, "-c", cfg_path]):
            try:
                proc = subprocess.Popen(
                    args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    **_subprocess_priority_kwargs(),
                )
                if wait_port(port, 2.0):
                    break
                proc.kill()
                proc = None
            except FileNotFoundError:
                return None
        if not proc:
            return None

        start = time.time()
        code = proxy_request(port, "https://www.gstatic.com/generate_204", CHECK_TIMEOUT)
        if code not in (200, 204):
            return None
        ping = (time.time() - start) * 1000

        if CHECK_INSTAGRAM:
            rem = max(2.0, CHECK_TIMEOUT - (time.time() - start))
            ig = proxy_request(port, "https://www.instagram.com/", rem)
            if ig is None or ig >= 500:
                return None
        return ping
    except Exception:
        return None
    finally:
        if proc:
            try:
                proc.kill()
                proc.wait(timeout=1)
            except Exception:
                pass
        try:
            os.remove(cfg_path)
        except Exception:
            pass

def check_one(url: str) -> dict:
    p = parse_any(url)
    if not p:
        return {"url": url, "ok": False, "ping": float('inf')}
    ping = check_hy2(p) if p["protocol"] == "hysteria2" else check_xray(p)
    return {"url": url, "ok": ping is not None, "ping": ping or float('inf')}

def check_batch(urls: List[str], workers: int = None) -> List[dict]:
    if not urls:
        return []
    if workers is None:
        workers = CHECK_WORKERS_LIGHT if len(urls) <= 10 else CHECK_WORKERS
    results = []
    with ThreadPoolExecutor(workers) as ex:
        for r in ex.map(check_one, urls):
            results.append(r)
    return results


# ==================== STATE ====================
def load_state() -> dict:
    default = {
        "last_replacement_ts": 0,
        "replacements_1h": [],
        "replacements_24h": [],
        "last_published_ts": 0,
        "last_published_hash": "",
        "last_mode": 0,
        "first_start_ts": 0,
        "last_pool_check_ts": 0,
    }
    if not os.path.exists(STATE_FILE):
        return default
    try:
        with open(STATE_FILE, encoding='utf-8') as f:
            s = json.load(f)
            for k, v in default.items():
                s.setdefault(k, v)
            return s
    except Exception:
        return default

def save_state(s: dict):
    with open(STATE_FILE, 'w', encoding='utf-8') as f:
        json.dump(s, f, indent=2, ensure_ascii=False)

def prune_state(state: dict, now: float):
    state["replacements_1h"] = [t for t in state.get("replacements_1h", []) if now - t < 3600]
    state["replacements_24h"] = [t for t in state.get("replacements_24h", []) if now - t < 86400]

def record_replacement(state: dict, now: float):
    state["last_replacement_ts"] = now
    state.setdefault("replacements_1h", []).append(now)
    state.setdefault("replacements_24h", []).append(now)
    prune_state(state, now)


# ==================== ANNOUNCE / PERSONALITY ====================
def _call_name() -> str:
    return f", {MOTHER_NAME}" if MOTHER_NAME else ""

def _greeting_phrase() -> str:
    h = datetime.now().hour
    if 5 <= h < 12:  return "Доброго утра"
    if 12 <= h < 18: return "Доброго дня"
    if 18 <= h < 23: return "Доброго вечера"
    return "Доброй ночи"

def _days_phrase(state: dict) -> str:
    start = state.get("first_start_ts") or time.time()
    days = int((time.time() - start) / 86400)
    if days < 1:      return ""
    if days == 1:     return "Работаю у вас уже 1 день. "
    if 2 <= days < 5: return f"Работаю у вас уже {days} дня. "
    return f"Работаю у вас уже {days} дней. "

def _fmt_ts(ts: float) -> str:
    if not ts:
        return "момента запуска"
    return datetime.fromtimestamp(ts).strftime("%d.%m %H:%M")

def detect_mode(state: dict, whitelist_len: int, target_count: int) -> int:
    now = time.time()
    prune_state(state, now)
    rep_1h = len(state.get("replacements_1h", []))
    rep_24h = len(state.get("replacements_24h", []))

    if whitelist_len < target_count or rep_1h >= 3:
        return 3
    if rep_24h >= 2:
        return 2
    return 1

def build_announce(state: dict, whitelist_len: int, target_count: int) -> str:
    mode = detect_mode(state, whitelist_len, target_count)
    g = _greeting_phrase()
    now = datetime.now()
    is_bday = (now.month == BIRTHDAY[0] and now.day == BIRTHDAY[1])
    n = "" if is_bday else _call_name()
    a = AGENT_NAME
    until = _fmt_ts(state.get("last_published_ts", 0))
    since = _fmt_ts(state.get("last_replacement_ts", 0))
    last_rep = _fmt_ts(state.get("last_replacement_ts", 0))
    count = len(state.get("replacements_24h", []))
    days = _days_phrase(state)
    sp = seasonal_phrase()

    if mode == 1:
        templates = [
            f"{sp}🌿 {g}{n}! Это {a}, ваш хранитель серверов. "
            f"Хорошие новости — всё тихо и спокойно. "
            f"Сервера работают ровно, я не менял их с {since}. "
            f"Подписка актуальна на {until}. {days}Приятного пользования!",
            f"{sp}🍃 {g}{n}! {a} на связи. "
            f"Мне приятно сообщить, что всё хорошо — "
            f"конфигурации в более чем стабильном состоянии, "
            f"новых выгрузок нет с {since}. {days}Пользуйтесь спокойно.",
            f"{sp}☀️ {g}{n}! Это {a}. "
            f"Сегодня всё спокойно: сервера работают без сбоев, "
            f"последняя замена была {since}. Я продолжаю присматривать за ними. "
            f"{days}Текущее состояние на {until}.",
            f"{sp}🌤 {g}{n}! {a} здесь. "
            f"Ничего не пришлось менять — подписка стабильна с {since}. "
            f"Сервера работают как надо, всё под контролем. {days}",
        ]
        return random.choice(templates)

    if mode == 2:
        templates = [
            f"{sp}🔄 {g}{n}. Это {a}. "
            f"Извините, что беспокою — сейчас сервера меняются часто, "
            f"и я не всегда успеваю проверять всё мгновенно. "
            f"Те, к которым вы привыкли, могут пропасть. "
            f"Последняя замена: {last_rep}, за сутки — {count}. "
            f"Не переживайте, я ищу для вас лучшие. {days}",
            f"{sp}🔄 {g}{n}! {a} здесь. "
            f"Честно говоря, сейчас непросто — конфиги часто меняются. "
            f"Я делаю всё возможное, чтобы у вас были быстрые и рабочие сервера. "
            f"Последняя замена: {last_rep}. {days}",
            f"{sp}🔄 {g}{n}. Это {a}. "
            f"Хочу предупредить: сейчас частая смена серверов — цензор мешает. "
            f"Не пугайтесь, если привычный сервер исчез — я уже ищу замену. "
            f"Последняя замена: {last_rep}, всего за сутки: {count}. {days}",
        ]
        return random.choice(templates)

    templates = [
        f"{sp}⚠️ {g}{n}... Извините, это {a}. "
        f"Сейчас мне очень тяжело найти для вас рабочие сервера — "
        f"цензор сильно мешает, конфиги умирают быстрее обычного. "
        f"Но я не сдаюсь. Пожалуйста, наберитесь терпения — "
        f"скоро всё наладится. {days}",
        f"{sp}⚠️ {g}{n}. {a} здесь. "
        f"Простите, что приходится говорить это, но сейчас сложный период — "
        f"сервера обновляются крайне часто, и я едва успеваю их проверять. "
        f"Я не сдаюсь и продолжаю искать. Всё наладится, обещаю. {days}",
        f"{sp}⚠️ {g}{n}! Это {a}. "
        f"Хочу честно сказать — сейчас трудные времена, цензор мешает. "
        f"Сервера могут пропадать, но я держусь и ищу замену. "
        f"Не волнуйтесь, у меня есть запас, и скоро всё станет лучше. {days}",
    ]
    return random.choice(templates)


# ==================== SUBSCRIPTION ====================
def _b64(s: str) -> str:
    return base64.b64encode(s.encode('utf-8')).decode('ascii')

def build_subscription(urls: List[str], title: str, announce: str) -> str:
    lines = [
        f"#profile-title: base64:{_b64(title)}",
        f"#announce: base64:{_b64(announce)}",
        "#profile-update-interval: 1",
    ]
    lines.extend(urls)
    content = "\n".join(lines)
    return base64.b64encode(content.encode('utf-8')).decode('ascii')

def _subscription_hash(urls: List[str], mode: int, season: str = "") -> str:
    body = "\n".join(urls) + f"|mode={mode}|s={season}"
    return hashlib.sha1(body.encode('utf-8')).hexdigest()[:16]

def should_publish(urls: List[str], state: dict, target_count: int) -> bool:
    if not state.get("last_published_ts"):
        return True
    hours = (time.time() - state["last_published_ts"]) / 3600
    if hours >= ANNOUNCE_REFRESH_HOURS:
        return True
    mode = detect_mode(state, len(urls), target_count)
    h = _subscription_hash(urls, mode, seasonal_hash())
    return h != state.get("last_published_hash", "")

def publish():
    if not os.path.isdir(".git"):
        return False
    try:
        st = subprocess.run(
            ["git", "status", "--porcelain", WHITELIST_FILE, POOL_FILE, SUBSCRIPTION_FILE, STATE_FILE, COUNTRY_CACHE_FILE],
            capture_output=True, text=True, timeout=10
        )
        if not st.stdout.strip():
            return False
        subprocess.run(["git", "add",
                        WHITELIST_FILE, POOL_FILE, SUBSCRIPTION_FILE, STATE_FILE, COUNTRY_CACHE_FILE],
                       check=True, timeout=10)
        subprocess.run(["git", "commit", "-m", f"update {datetime.now().isoformat(timespec='seconds')}"],
                       check=True, timeout=10, capture_output=True)
        subprocess.run(["git", "push"], check=True, timeout=30, capture_output=True)
        log("📤 git push OK")
        return True
    except subprocess.CalledProcessError as e:
        log(f"git push failed: {e.stderr}")
        return False
    except Exception as e:
        log(f"publish error: {e}")
        return False

def publish_subscription(urls: List[str], state: dict, force: bool = False) -> bool:
    now = time.time()
    if not state.get("first_start_ts"):
        state["first_start_ts"] = now
    if not force and not should_publish(urls, state, TARGET_COUNT):
        mode = detect_mode(state, len(urls), TARGET_COUNT)
        log(f"📦 Подписка не изменилась (режим {mode}, {len(urls)}) — пропуск")
        return False

    named = rename_configs(urls)
    announce = build_announce(state, len(urls), TARGET_COUNT)
    sub_b64 = build_subscription(named, PROJECT_NAME, announce)
    mode = detect_mode(state, len(urls), TARGET_COUNT)

    with open(SUBSCRIPTION_FILE, 'w', encoding='utf-8') as f:
        f.write(sub_b64)

    state["last_published_hash"] = _subscription_hash(urls, mode, seasonal_hash())
    state["last_published_ts"] = now
    state["last_mode"] = mode
    save_state(state)
    _save_country_cache()

    log(f"📦 Опубликовано: {len(named)} конфигов, режим {mode}")
    log(f"   announce: {announce}")
    publish()
    return True


# ==================== COLD START / HOURLY / RECOVERY ====================
def cold_start() -> bool:
    if not _IS_TERMUX and (is_gaming() or gaming_recently()):
        log("🎮 Игра — cold_start отложен")
        return False
    sources = load_lines(SOURCES_FILE)
    if not sources:
        log("sources.txt пуст — нечего парсить")
        return False
    log(f"Fetch {len(sources)} sources...")
    texts = fetch_sources(sources)
    log(f"Got {len(texts)} responses")

    candidates = []
    for t in texts:
        candidates.extend(extract_configs(t))
    candidates = list(dict.fromkeys(candidates))
    log(f"Unique configs: {len(candidates)}")
    if not candidates:
        return False

    log("TCP prefilter...")
    alive = tcp_prefilter(candidates)
    log(f"TCP-alive: {len(alive)}")
    if len(alive) > MAX_CANDIDATES:
        alive = alive[:MAX_CANDIDATES]

    log(f"Full check ({len(alive)} configs)...")
    results = check_batch(alive)
    ok = sorted([r for r in results if r["ok"]], key=lambda x: x["ping"])
    log(f"Working: {len(ok)}")
    if not ok:
        return False

    whitelist = [r["url"] for r in ok[:TARGET_COUNT]]
    pool = [r["url"] for r in ok[TARGET_COUNT:TARGET_COUNT + POOL_SIZE]]
    save_lines(WHITELIST_FILE, whitelist)
    save_lines(POOL_FILE, pool)
    log(f"Whitelist: {len(whitelist)}, Pool: {len(pool)}, best: {ok[0]['ping']:.0f}ms")

    state = load_state()
    state["first_start_ts"] = state.get("first_start_ts") or time.time()
    save_state(state)
    publish_subscription(whitelist, state, force=True)
    return True


def _quick_pool_check(state: dict):
    pool = load_lines(POOL_FILE)
    if not pool:
        return
    last_check = state.get("last_pool_check_ts", 0)
    hours = (time.time() - last_check) / 3600
    if hours < 12:
        return

    log(f"🔍 Быстрая проверка pool (первые 5 из {len(pool)})...")
    sample = pool[:5]
    pr = check_batch(sample)
    pool_alive = [r for r in pr if r["ok"]]

    if len(pool_alive) < len(sample):
        log(f"   Pool: {len(pool_alive)}/{len(sample)} живы — пополняю")
        sources = load_lines(SOURCES_FILE)
        if sources:
            texts = fetch_sources(sources)
            fresh = []
            for t in texts:
                fresh.extend(extract_configs(t))
            fresh = [u for u in dict.fromkeys(fresh) if u not in set(pool)]
            if fresh:
                fresh = tcp_prefilter(fresh)[:50]
                fr = check_batch(fresh)
                merged = pool_alive + [r for r in fr if r["ok"]]
                merged.sort(key=lambda x: x["ping"])
                save_lines(POOL_FILE, [r["url"] for r in merged[:POOL_SIZE]])
                log(f"   Pool обновлён: {len(merged[:POOL_SIZE])}")
    else:
        log(f"   Pool жив: {len(pool_alive)}/{len(sample)}")

    state["last_pool_check_ts"] = time.time()
    save_state(state)


def hourly_cycle() -> bool:
    if not _IS_TERMUX and (is_gaming() or gaming_recently()):
        log("🎮 Игра — hourly_cycle отложен")
        return False

    state = load_state()
    whitelist = load_lines(WHITELIST_FILE)
    if not whitelist:
        return cold_start()

    log(f"Re-checking {len(whitelist)} published configs...")
    checked = check_batch(whitelist, workers=len(whitelist))
    alive = [r for r in checked if r["ok"]]
    alive.sort(key=lambda x: x["ping"])
    now = time.time()
    prune_state(state, now)

    if len(alive) == len(whitelist):
        log(f"All alive, best {alive[0]['ping']:.0f}ms")
        publish_subscription(whitelist, state)
        save_state(state)
        return False

    log(f"Alive: {len(alive)}/{len(whitelist)}, refill needed")

    if len(alive) == 0:
        log("⚠️  Все провалились — вероятно проблема с сетью. Жду 10 мин.")
        save_state(state)
        time.sleep(600)
        return False

    old_set = set(whitelist)

    if len(alive) < TARGET_COUNT:
        pool = [u for u in load_lines(POOL_FILE) if u not in old_set]
        if pool:
            log(f"Checking pool ({len(pool)})...")
            pr = check_batch(pool, workers=min(len(pool), 40))
            alive.extend([r for r in pr if r["ok"]])

    if len(alive) < TARGET_COUNT:
        log("Pool insufficient — fetching sources...")
        sources = load_lines(SOURCES_FILE)
        texts = fetch_sources(sources)
        fresh = []
        for t in texts:
            fresh.extend(extract_configs(t))
        fresh = [u for u in dict.fromkeys(fresh) if u not in old_set]
        fresh = tcp_prefilter(fresh)[:MAX_CANDIDATES]
        log(f"Fresh candidates: {len(fresh)}")
        if fresh:
            fr = check_batch(fresh)
            alive.extend([r for r in fr if r["ok"]])

    if not alive:
        log("❌ Рабочих не нашли — попробую в следующем цикле")
        save_state(state)
        return False

    alive.sort(key=lambda x: x["ping"])
    new_whitelist = [r["url"] for r in alive[:TARGET_COUNT]]
    new_pool = [r["url"] for r in alive[TARGET_COUNT:TARGET_COUNT + POOL_SIZE]]

    if set(new_whitelist) != old_set:
        record_replacement(state, now)

    save_lines(WHITELIST_FILE, new_whitelist)
    save_lines(POOL_FILE, new_pool)
    log(f"Updated: {len(new_whitelist)}, best {alive[0]['ping']:.0f}ms")
    publish_subscription(new_whitelist, state, force=True)
    return True


def startup_recovery():
    state = load_state()
    now = time.time()
    log(f"📅 Сегодня: {datetime.now().strftime('%d.%m.%Y %H:%M')}")

    if not state.get("first_start_ts"):
        log("🆕 Первый запуск — cold start")
        state["first_start_ts"] = now
        save_state(state)
        cold_start()
        return

    last_pub = state.get("last_published_ts", 0)
    hours_down = (now - last_pub) / 3600 if last_pub else 0
    if hours_down > 1:
        if hours_down < 24:
            log(f"⏱ Был в оффлайне {hours_down:.1f} ч")
        else:
            log(f"⏱ Был в оффлайне {hours_down/24:.1f} дн — проверяю всё")

    whitelist = load_lines(WHITELIST_FILE)
    if not whitelist:
        log("⚠️  Whitelist пуст — cold start")
        cold_start()
        return

    log(f"🔍 Проверяю {len(whitelist)} конфигов из whitelist...")
    checked = check_batch(whitelist, workers=len(whitelist))
    alive = [r for r in checked if r["ok"]]
    alive.sort(key=lambda x: x["ping"])
    prune_state(state, now)

    if len(alive) == len(whitelist):
        log(f"✅ Все {len(alive)} живы, лучший {alive[0]['ping']:.0f}мс")
        if should_publish(whitelist, state, TARGET_COUNT):
            log("📅 Дата/сезон изменились — обновляю announce")
            publish_subscription(whitelist, state, force=True)
        else:
            log("📦 Подписка актуальна")
        _quick_pool_check(state)
        return

    log(f"⚠️  Живых {len(alive)}/{len(whitelist)} — нужен refill")
    old_set = set(whitelist)

    if len(alive) < TARGET_COUNT:
        pool = [u for u in load_lines(POOL_FILE) if u not in old_set]
        if pool:
            log(f"🔍 Проверяю pool ({len(pool)})...")
            pr = check_batch(pool, workers=min(len(pool), 40))
            pool_alive = [r for r in pr if r["ok"]]
            alive.extend(pool_alive)
            log(f"   Из pool живо: {len(pool_alive)}")

    if len(alive) < TARGET_COUNT:
        log("📥 Pool недостаточно — фетчу источники...")
        sources = load_lines(SOURCES_FILE)
        if sources:
            texts = fetch_sources(sources)
            fresh = []
            for t in texts:
                fresh.extend(extract_configs(t))
            fresh = [u for u in dict.fromkeys(fresh) if u not in old_set]
            if fresh:
                fresh = tcp_prefilter(fresh)[:MAX_CANDIDATES]
                log(f"   Кандидатов после TCP: {len(fresh)}")
                if fresh:
                    fr = check_batch(fresh)
                    alive.extend([r for r in fr if r["ok"]])

    if not alive:
        log("❌ Рабочих не нашли")
        save_state(state)
        return

    alive.sort(key=lambda x: x["ping"])
    new_whitelist = [r["url"] for r in alive[:TARGET_COUNT]]
    new_pool = [r["url"] for r in alive[TARGET_COUNT:TARGET_COUNT + POOL_SIZE]]

    save_lines(WHITELIST_FILE, new_whitelist)
    save_lines(POOL_FILE, new_pool)

    if set(new_whitelist) != old_set:
        record_replacement(state, now)

    publish_subscription(new_whitelist, state, force=True)
    log(f"✅ Восстановлено: {len(new_whitelist)}, лучший {alive[0]['ping']:.0f}мс")


# ==================== MAIN ====================
def main():
    os.makedirs(TEMP_DIR, exist_ok=True)
    if _IS_WIN:
        try:
            sys.stdout.reconfigure(encoding='utf-8')
            sys.stderr.reconfigure(encoding='utf-8')
        except Exception:
            pass

    _lower_priority_once()
    ensure_cores()
    _load_country_cache()
    log(f"RKP_Lite запущен. Цель: {TARGET_COUNT}, интервал {CHECK_INTERVAL}с")
    log(f"Платформа: {_SYSTEM}/{_ARCH}" + (" (Termux)" if _IS_TERMUX else ""))
    log(f"Instagram check: {'ON' if CHECK_INSTAGRAM else 'OFF'}")
    log(f"Агент: {AGENT_NAME}, пользователь: {MOTHER_NAME}")

    try:
        import psutil  # noqa
    except ImportError:
        if not _IS_TERMUX:
            log("⚠️  psutil не установлен — детект Tanki.exe ОТКЛЮЧЁН!")
            log("    Установи: pip install psutil")

    # Ждём окончания игры если она сейчас
    if not _IS_TERMUX:
        while not _stop and (is_gaming() or gaming_recently()):
            if is_gaming():
                log("🎮 Игра — ждём перед стартом")
            time.sleep(5)
    if _stop:
        return

    try:
        startup_recovery()
    except Exception as e:
        log(f"Ошибка startup_recovery: {e}")

    next_check = time.time() + CHECK_INTERVAL

    while not _stop:
        if not _IS_TERMUX and (is_gaming() or gaming_recently()):
            if is_gaming():
                log("🎮 Игра — пауза")
            while not _stop and (is_gaming() or gaming_recently()):
                time.sleep(5)
            if _stop:
                break
            log("✅ Игра закончилась")
            next_check = time.time()

        if time.time() >= next_check:
            try:
                if not load_lines(WHITELIST_FILE):
                    cold_start()
                else:
                    hourly_cycle()
            except Exception as e:
                log(f"Ошибка цикла: {e}")
            next_check = time.time() + CHECK_INTERVAL
            log(f"Следующая проверка через {CHECK_INTERVAL // 60} мин")

        time.sleep(5)

    log("Остановлен.")


if __name__ == "__main__":
    main()