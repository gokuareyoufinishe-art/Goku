# -*- coding: utf-8 -*-
import telebot
import subprocess
import os
import zipfile
import tempfile
import shutil
from telebot import types
import time
from datetime import datetime, timedelta
import psutil
import sqlite3
import json
import logging
import signal
import threading
import re
import sys
import atexit
import requests
from dotenv import load_dotenv

# --- Load environment variables ---
load_dotenv()

# --- Flask Keep Alive ---
from flask import Flask
from threading import Thread

app = Flask('')

@app.route('/')
def home():
    return "I am 👿 MASTER 👿 HOSTING BOT"

def run_flask():
    port = int(os.environ.get("PORT", 8080))
    app.run(host='0.0.0.0', port=port)

def keep_alive():
    t = Thread(target=run_flask)
    t.daemon = True
    t.start()
    print("Flask Keep-Alive server started.")
# --- End Flask Keep Alive ---

# --- Configuration FROM .env FILE ---
TOKEN = os.getenv('TOKEN', '8815098181:AAGa6jPh5-wWk8hm23VjdMplvx1xp_oBq8I')
OWNER_ID = int(os.getenv('OWNER_ID', 8687304648))
ADMIN_ID = int(os.getenv('ADMIN_ID', 8687304648))
YOUR_USERNAME = os.getenv('YOUR_USERNAME', 'XD_DEVILXKILLER')
UPDATE_CHANNEL = os.getenv('UPDATE_CHANNEL', 'RANDIAPEX')

FREE_USER_LIMIT = int(os.getenv('FREE_USER_LIMIT', 2))
SUBSCRIBED_USER_LIMIT = int(os.getenv('SUBSCRIBED_USER_LIMIT', 20))
ADMIN_LIMIT = int(os.getenv('ADMIN_LIMIT', 999))
OWNER_LIMIT = float('inf')

# Folder setup
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_BOTS_DIR = os.path.join(BASE_DIR, 'upload_bots')
IROTECH_DIR = os.path.join(BASE_DIR, 'inf')
DATABASE_PATH = os.path.join(IROTECH_DIR, 'bot_data.db')

os.makedirs(UPLOAD_BOTS_DIR, exist_ok=True)
os.makedirs(IROTECH_DIR, exist_ok=True)

bot = telebot.TeleBot(TOKEN)

# --- Locks & Data structures ---
DB_LOCK = threading.Lock()

bot_scripts = {}
user_subscriptions = {}
user_files = {}
active_users = set()
admin_ids = {ADMIN_ID, OWNER_ID}
banned_users = set()
user_limits = {}
bot_locked = False

pending_modules = {}
manual_install_requests = {}
mandatory_channels = {}
pending_zip_files = {}

# --- Security Settings ---
SECURITY_CONFIG = {
    'max_file_size': 20 * 1024 * 1024,
    'max_script_runtime': 3600,
    'allowed_extensions': ['.py', '.js', '.zip', '.txt', '.json', '.env'],
}

# --- HIGH SECURITY SCANNER -------------------------------------------------
# This scanner targets REAL attacks (token theft, credential exfil, reverse
# shells, destructive commands, obfuscation) while ALLOWING normal bot code
# like: telebot, requests, os.path, re, open(), datetime, sqlite3, flask...
# ----------------------------------------------------------------------------

# Patterns that indicate serious malicious intent. If ANY of these match,
# the file is blocked and sent to admin for manual approval.
HIGH_RISK_PATTERNS = [
    # --- Bot token theft / credential theft ---
    r'(?i)\bbot_?token\b\s*[:=]\s*[\'"][0-9]{6,12}:[A-Za-z0-9_-]{30,}',
    r'(?i)\b[0-9]{8,12}:[A-Za-z0-9_-]{30,}\b',               # hardcoded token
    r'(?i)\btelegram[_-]?token\b',
    r'(?i)\bapi[_-]?hash\b\s*[:=]',
    r'(?i)\bapi[_-]?id\b\s*[:=]\s*\d{6,}',
    r'(?i)\.env\b.*\b(token|secret|key|password)',
    r'(?i)\bos\.environ\b.*\b(token|secret|key|password|api)\b',
    r'(?i)\bgetenv\s*\(\s*[\'"][^\'"]*(token|secret|key|password)',
    r'(?i)\bdotenv\b',                                         # reading .env is suspicious in uploaded scripts
    r'(?i)\bload_dotenv\b',

    # --- Reverse shells / remote execution ---
    r'(?i)\b(socket\.socket|socket\.create_connection)\b.*\b(connect|send|recv)\b',
    r'(?i)\bpty\.spawn\b',
    r'(?i)\bos\.dup2\b',
    r'(?i)\bsubprocess\.(Popen|call|run|check_output)\b.*\b(shell\s*=\s*True)\b',
    r'(?i)\bos\.system\s*\(',
    r'(?i)\bos\.popen\s*\(',
    r'(?i)\bos\.exec[lv]p?e?\s*\(',
    r'(?i)\bos\.spawn[lv]p?e?\s*\(',
    r'(?i)\bcommands\.getoutput\b',
    r'(?i)\bpty\b.*\bimport\b',
    r'(?i)/bin/(ba)?sh',
    r'(?i)\bnc\s+-e\b',
    r'(?i)\bnetcat\b',
    r'(?i)\bbash\s+-i\b',

    # --- Code injection / obfuscation ---
    r'(?i)\beval\s*\(\s*(base64|codecs|bytes)',
    r'(?i)\bexec\s*\(\s*(base64|codecs|bytes)',
    r'(?i)\b__import__\s*\(\s*[\'"]os[\'"]',
    r'(?i)\b__import__\s*\(\s*[\'"]subprocess[\'"]',
    r'(?i)\bcompile\s*\(.*\bexec\b',
    r'(?i)\bmarshal\.loads\b',
    r'(?i)\bpickle\.loads\b.*\bbase64\b',
    r'(?i)\bcodecs\.decode\s*\(.*base64',
    r'(?i)base64\.b64decode\s*\(.*\)\s*\)\s*\)',             # chained b64 exec

    # --- Destructive filesystem commands ---
    r'(?i)\bshutil\.rmtree\s*\(\s*[\'"]?[/~]',
    r'(?i)\brm\s+-rf\s+/',
    r'(?i)\brm\s+-rf\s+\*',
    r'(?i)\bdd\s+if=/dev/(zero|random|urandom)\b',
    r'(?i)\bmkfs\b',
    r'(?i)\bformat\s+[a-z]:',
    r'(?i)\bchmod\s+777\b',
    r'(?i)\bchmod\s+\+x\b.*\b(/tmp|/var|/etc|/root)',
    r'(?i)\b(shutdown|reboot|poweroff|halt)\b',

    # --- SSH key / system file theft ---
    r'(?i)/etc/(passwd|shadow)',
    r'(?i)\.ssh/(id_rsa|id_dsa|authorized_keys|known_hosts)',
    r'(?i)\bopen\s*\(\s*[\'"]/etc/',
    r'(?i)\bopen\s*\(\s*[\'"].*\.ssh/',

    # --- Remote download & execute (dropper) ---
    r'(?i)\b(requests|urllib|urlopen|wget|curl)\b.*\|\s*(sh|bash)',
    r'(?i)\bos\.system\s*\(\s*[\'"].*(wget|curl)',
    r'(?i)\bsubprocess\..*(wget|curl).*\|\s*(sh|bash)',

    # --- Keylogging / spyware ---
    r'(?i)\bpynput\b',
    r'(?i)\bkeyboard\.(on_press|hook|Listener)\b',
    r'(?i)\bpyautogui\b.*\b(screenshot|click|typewrite)\b',
    r'(?i)\bImageGrab\b',
    r'(?i)\bGetAsyncKeyState\b',
    r'(?i)\bSetWindowsHookEx\b',

    # --- Crypto mining / miner download ---
    r'(?i)\bxmrig\b',
    r'(?i)\bstratum\+tcp\b',
    r'(?i)\bminerd\b',
    r'(?i)\bcoinhive\b',

    # --- Windows destructive / persistence ---
    r'(?i)\bschtasks\s+/create\b',
    r'(?i)\breg\s+add\b',
    r'(?i)\bregedit\b',
    r'(?i)\bcrontab\s+-r\b',
    r'(?i)\brm\s+-rf\s+/etc',
    r'(?i)\bsystemctl\s+(disable|stop|mask)\b',

    # --- Privilege escalation helpers ---
    r'(?i)\bsudo\b\s+',
    r'(?i)\brunas\b',
    r'(?i)\bbypassuac\b',

    # --- Environment dump to attacker ---
    r'(?i)\b(os\.environ|dict\(os\.environ\))\b.*\b(requests\.(post|get)|urllib|socket|smtp)',
    r'(?i)\bprint\s*\(\s*os\.environ\b',
]

# Compile once for speed
_HIGH_RISK_REGEX = [re.compile(p, re.IGNORECASE) for p in HIGH_RISK_PATTERNS]

# File names that should NEVER be inside an uploaded zip (credential files)
BLOCKED_FILENAMES = {'.env', 'id_rsa', 'id_dsa', 'authorized_keys',
                     'known_hosts', '.bash_history', '.zsh_history'}


def _scan_text_for_threats(text: str, source_name: str):
    """Return (is_safe, reason). Scans a single text blob."""
    if not text:
        return True, ""
    for rx in _HIGH_RISK_REGEX:
        m = rx.search(text)
        if m:
            snippet = m.group(0)
            if len(snippet) > 80:
                snippet = snippet[:80] + "..."
            return False, f"{source_name}: suspicious code -> `{snippet}`"
    return True, ""


def check_code_security(file_path, file_type):
    """High-security scan for a single .py/.js file."""
    try:
        if os.path.getsize(file_path) > SECURITY_CONFIG['max_file_size']:
            return False, "File too large (max 20MB)."
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        safe, reason = _scan_text_for_threats(content, os.path.basename(file_path))
        if not safe:
            logger.warning(f"🚨 Security block: {reason}")
            return False, reason
        return True, "Code is safe"
    except Exception as e:
        logger.error(f"Security check error: {e}")
        return False, f"Security check error: {e}"


def scan_zip_security(zip_path):
    """High-security scan for a zip archive (all text files inside)."""
    try:
        if os.path.getsize(zip_path) > SECURITY_CONFIG['max_file_size']:
            return False, "Archive too large (max 20MB)."
        with zipfile.ZipFile(zip_path, 'r') as zf:
            for info in zf.infolist():
                name = info.filename
                # Block credential filenames anywhere in the zip
                base = os.path.basename(name).lower()
                if base in BLOCKED_FILENAMES:
                    return False, f"Archive contains blocked file `{name}`"
                # Zip-slip protection
                if name.startswith('/') or '..' in name.split('/'):
                    return False, f"Archive has unsafe path `{name}`"
                # Scan text-like files
                if name.lower().endswith(('.py', '.js', '.txt', '.sh', '.bat',
                                          '.cmd', '.json', '.env', '.cfg', '.ini')):
                    try:
                        with zf.open(name) as f:
                            content = f.read(2 * 1024 * 1024).decode('utf-8', errors='ignore')
                    except Exception:
                        continue
                    safe, reason = _scan_text_for_threats(content, name)
                    if not safe:
                        return False, reason
        return True, "Archive is safe"
    except zipfile.BadZipFile as e:
        return False, f"Bad zip: {e}"
    except Exception as e:
        return False, f"Error scanning archive: {e}"
# --------------------------- END HIGH SECURITY -----------------------------


# --- Mandatory Channels Functions ---
def is_user_member(user_id, channel_id):
    try:
        chat_member = bot.get_chat_member(channel_id, user_id)
        return chat_member.status in ['member', 'administrator', 'creator']
    except Exception as e:
        logger.error(f"Error checking channel membership for {user_id} in {channel_id}: {e}")
        return False

def check_mandatory_subscription(user_id):
    if not mandatory_channels:
        return True, []
    not_joined = []
    for channel_id, channel_info in mandatory_channels.items():
        if not is_user_member(user_id, channel_id):
            not_joined.append((channel_id, channel_info))
    if not_joined:
        return False, not_joined
    return True, []

def save_mandatory_channel(channel_id, channel_username, channel_name, added_by):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            added_date = datetime.now().isoformat()
            c.execute('INSERT OR REPLACE INTO mandatory_channels (channel_id, channel_username, channel_name, added_by, added_date) VALUES (?, ?, ?, ?, ?)',
                      (channel_id, channel_username, channel_name, added_by, added_date))
            conn.commit()
            mandatory_channels[channel_id] = {'username': channel_username, 'name': channel_name}
            logger.info(f"Saved mandatory channel: {channel_name} ({channel_id})")
            return True
        except Exception as e:
            logger.error(f"Error saving channel: {e}", exc_info=True)
            return False
        finally:
            conn.close()

def remove_mandatory_channel_db(channel_id):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('DELETE FROM mandatory_channels WHERE channel_id = ?', (channel_id,))
            conn.commit()
            mandatory_channels.pop(channel_id, None)
            logger.info(f"Removed mandatory channel: {channel_id}")
            return True
        except Exception as e:
            logger.error(f"Error removing channel: {e}", exc_info=True)
            return False
        finally:
            conn.close()

def create_mandatory_channels_menu():
    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.row(
        types.InlineKeyboardButton('➕ Add Channel', callback_data='add_mandatory_channel'),
        types.InlineKeyboardButton('➖ Remove Channel', callback_data='remove_mandatory_channel')
    )
    markup.row(types.InlineKeyboardButton('📋 List Channels', callback_data='list_mandatory_channels'))
    markup.row(types.InlineKeyboardButton('🔙 Back to Main', callback_data='back_to_main'))
    return markup

def create_subscription_check_message(not_joined_channels):
    message = "📢 **Important: Join Our Channels First:**\n\n"
    markup = types.InlineKeyboardMarkup()
    for channel_id, channel_info in not_joined_channels:
        channel_username = channel_info.get('username', '')
        channel_name = channel_info.get('name', 'Channel')
        if channel_username:
            channel_link = f"https://t.me/{channel_username.replace('@', '')}"
        else:
            channel_link = f"https://t.me/c/{str(channel_id).replace('-100', '')}"
        message += f"• {channel_name}\n"
        markup.add(types.InlineKeyboardButton(f"Join {channel_name}", url=channel_link))
    markup.add(types.InlineKeyboardButton("✅ Verify Subscription", callback_data='check_subscription_status'))
    return message, markup


# --- Logging Setup ---
logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# --- Command Button Layouts ---
COMMAND_BUTTONS_LAYOUT_USER_SPEC = [
    ["📢 Updates Channel"],
    ["📤 Upload File", "📂 Check Files"],
    ["⚡ Bot Speed", "📊 Statistics"],
    ["📞 Contact Owner"],
    ["📦 Manual Install", "🆘 Help"]
]

ADMIN_COMMAND_BUTTONS_LAYOUT_USER_SPEC = [
    ["📢 Updates Channel"],
    ["📤 Upload File", "📂 Check Files"],
    ["⚡ Bot Speed", "📊 Statistics"],
    ["💳 Subscriptions", "📢 Broadcast"],
    ["🔒 Lock Bot", "🟢 Running All Code"],
    ["👑 Admin Panel", "📞 Contact Owner"],
    ["📢 Channel Add", "🛠️ Manual Install"],
    ["👥 User Management", "⚙️ Settings"]
]


# --- Database Setup ---
def init_db():
    logger.info(f"Initializing database at: {DATABASE_PATH}")
    try:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS subscriptions
                     (user_id INTEGER PRIMARY KEY, expiry TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS user_files
                     (user_id INTEGER, file_name TEXT, file_type TEXT,
                      PRIMARY KEY (user_id, file_name))''')
        c.execute('''CREATE TABLE IF NOT EXISTS active_users
                     (user_id INTEGER PRIMARY KEY, join_date TEXT, last_seen TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS admins
                     (user_id INTEGER PRIMARY KEY, added_by INTEGER, added_date TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS banned_users
                     (user_id INTEGER PRIMARY KEY, reason TEXT, banned_by INTEGER, ban_date TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS user_limits
                     (user_id INTEGER PRIMARY KEY, file_limit INTEGER, set_by INTEGER, set_date TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS mandatory_channels
                     (channel_id TEXT PRIMARY KEY,
                      channel_username TEXT,
                      channel_name TEXT,
                      added_by INTEGER,
                      added_date TEXT)''')
        c.execute('''CREATE TABLE IF NOT EXISTS install_logs
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      user_id INTEGER,
                      module_name TEXT,
                      package_name TEXT,
                      status TEXT,
                      log TEXT,
                      install_date TEXT)''')
        c.execute('INSERT OR IGNORE INTO admins (user_id, added_by, added_date) VALUES (?, ?, ?)',
                  (OWNER_ID, OWNER_ID, datetime.now().isoformat()))
        if ADMIN_ID != OWNER_ID:
            c.execute('INSERT OR IGNORE INTO admins (user_id, added_by, added_date) VALUES (?, ?, ?)',
                      (ADMIN_ID, OWNER_ID, datetime.now().isoformat()))
        conn.commit()
        conn.close()
        logger.info("Database initialized successfully.")
    except Exception as e:
        logger.error(f"❌ Database initialization error: {e}", exc_info=True)

def load_data():
    logger.info("Loading data from database...")
    try:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        c.execute('SELECT user_id, expiry FROM subscriptions')
        for user_id, expiry in c.fetchall():
            try:
                user_subscriptions[user_id] = {'expiry': datetime.fromisoformat(expiry)}
            except ValueError:
                logger.warning(f"⚠️ Invalid expiry for {user_id}: {expiry}")
        c.execute('SELECT user_id, file_name, file_type FROM user_files')
        for user_id, file_name, file_type in c.fetchall():
            user_files.setdefault(user_id, []).append((file_name, file_type))
        c.execute('SELECT user_id FROM active_users')
        active_users.update(uid for (uid,) in c.fetchall())
        c.execute('SELECT user_id FROM admins')
        admin_ids.update(uid for (uid,) in c.fetchall())
        c.execute('SELECT user_id FROM banned_users')
        banned_users.update(uid for (uid,) in c.fetchall())
        c.execute('SELECT user_id, file_limit FROM user_limits')
        for user_id, file_limit in c.fetchall():
            user_limits[user_id] = file_limit
        c.execute('SELECT channel_id, channel_username, channel_name FROM mandatory_channels')
        for channel_id, channel_username, channel_name in c.fetchall():
            mandatory_channels[channel_id] = {'username': channel_username, 'name': channel_name}
        conn.close()
        logger.info(f"Data loaded: {len(active_users)} users, {len(user_subscriptions)} subs, "
                    f"{len(admin_ids)} admins, {len(banned_users)} banned, {len(user_limits)} limits, "
                    f"{len(mandatory_channels)} channels.")
    except Exception as e:
        logger.error(f"❌ Error loading data: {e}", exc_info=True)


init_db()
load_data()


# --- User management DB ---
def is_user_banned(user_id):
    return user_id in banned_users

def ban_user_db(user_id, reason, banned_by):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('INSERT OR REPLACE INTO banned_users (user_id, reason, banned_by, ban_date) VALUES (?, ?, ?, ?)',
                      (user_id, reason, banned_by, datetime.now().isoformat()))
            conn.commit()
            banned_users.add(user_id)
            return True
        except Exception as e:
            logger.error(f"ban_user_db error: {e}", exc_info=True)
            return False
        finally:
            conn.close()

def unban_user_db(user_id):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('DELETE FROM banned_users WHERE user_id = ?', (user_id,))
            conn.commit()
            banned_users.discard(user_id)
            return True
        except Exception as e:
            logger.error(f"unban_user_db error: {e}", exc_info=True)
            return False
        finally:
            conn.close()

def set_user_limit_db(user_id, limit, set_by):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('INSERT OR REPLACE INTO user_limits (user_id, file_limit, set_by, set_date) VALUES (?, ?, ?, ?)',
                      (user_id, limit, set_by, datetime.now().isoformat()))
            conn.commit()
            user_limits[user_id] = limit
            return True
        except Exception as e:
            logger.error(f"set_user_limit_db error: {e}", exc_info=True)
            return False
        finally:
            conn.close()

def remove_user_limit_db(user_id):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('DELETE FROM user_limits WHERE user_id = ?', (user_id,))
            conn.commit()
            user_limits.pop(user_id, None)
            return True
        except Exception as e:
            logger.error(f"remove_user_limit_db error: {e}", exc_info=True)
            return False
        finally:
            conn.close()


# --- Helpers ---
def get_user_folder(user_id):
    user_folder = os.path.join(UPLOAD_BOTS_DIR, str(user_id))
    os.makedirs(user_folder, exist_ok=True)
    return user_folder

def get_user_file_limit(user_id):
    if user_id == OWNER_ID: return OWNER_LIMIT
    if user_id in admin_ids: return ADMIN_LIMIT
    if user_id in user_limits: return user_limits[user_id]
    if user_id in user_subscriptions and user_subscriptions[user_id]['expiry'] > datetime.now():
        return SUBSCRIBED_USER_LIMIT
    return FREE_USER_LIMIT

def get_user_file_count(user_id):
    return len(user_files.get(user_id, []))

def is_bot_running(script_owner_id, file_name):
    script_key = f"{script_owner_id}_{file_name}"
    script_info = bot_scripts.get(script_key)
    if script_info and script_info.get('process'):
        try:
            proc = psutil.Process(script_info['process'].pid)
            is_running = proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
            if not is_running:
                if 'log_file' in script_info and hasattr(script_info['log_file'], 'close') and not script_info['log_file'].closed:
                    try: script_info['log_file'].close()
                    except Exception: pass
                bot_scripts.pop(script_key, None)
            return is_running
        except psutil.NoSuchProcess:
            if 'log_file' in script_info and hasattr(script_info['log_file'], 'close') and not script_info['log_file'].closed:
                try: script_info['log_file'].close()
                except Exception: pass
            bot_scripts.pop(script_key, None)
            return False
        except Exception as e:
            logger.error(f"is_bot_running error: {e}", exc_info=True)
            return False
    return False

def kill_process_tree(process_info):
    pid = None
    script_key = process_info.get('script_key', 'N/A')
    try:
        if 'log_file' in process_info and hasattr(process_info['log_file'], 'close') and not process_info['log_file'].closed:
            try: process_info['log_file'].close()
            except Exception: pass
        process = process_info.get('process')
        if process and hasattr(process, 'pid'):
            pid = process.pid
            if pid:
                try:
                    parent = psutil.Process(pid)
                    children = parent.children(recursive=True)
                    for child in children:
                        try: child.terminate()
                        except psutil.NoSuchProcess: pass
                        except Exception:
                            try: child.kill()
                            except Exception: pass
                    gone, alive = psutil.wait_procs(children, timeout=1)
                    for p in alive:
                        try: p.kill()
                        except Exception: pass
                    try:
                        parent.terminate()
                        try: parent.wait(timeout=1)
                        except psutil.TimeoutExpired:
                            parent.kill()
                    except psutil.NoSuchProcess: pass
                    except Exception:
                        try: parent.kill()
                        except Exception: pass
                except psutil.NoSuchProcess: pass
    except Exception as e:
        logger.error(f"kill_process_tree error for {script_key}: {e}", exc_info=True)


# --- Module mapping ---
TELEGRAM_MODULES = {
    'telebot': 'pyTelegramBotAPI',
    'telegram': 'python-telegram-bot',
    'python_telegram_bot': 'python-telegram-bot',
    'aiogram': 'aiogram',
    'pyrogram': 'pyrogram',
    'telethon': 'telethon',
    'telepot': 'telepot',
    'tgcrypto': 'tgcrypto',
    'bs4': 'beautifulsoup4',
    'requests': 'requests',
    'pillow': 'Pillow',
    'PIL': 'Pillow',
    'cv2': 'opencv-python',
    'yaml': 'PyYAML',
    'dotenv': 'python-dotenv',
    'dateutil': 'python-dateutil',
    'pandas': 'pandas',
    'numpy': 'numpy',
    'flask': 'Flask',
    'django': 'Django',
    'sqlalchemy': 'SQLAlchemy',
    'psutil': 'psutil',
    # core modules -> None = no install
    'asyncio': None, 'json': None, 'datetime': None, 'os': None, 'sys': None,
    're': None, 'time': None, 'math': None, 'random': None, 'logging': None,
    'threading': None, 'subprocess': None, 'zipfile': None, 'tempfile': None,
    'shutil': None, 'sqlite3': None, 'atexit': None, 'signal': None,
}


def save_install_log(user_id, module_name, package_name, status, log):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('INSERT INTO install_logs (user_id, module_name, package_name, status, log, install_date) VALUES (?, ?, ?, ?, ?, ?)',
                      (user_id, module_name, package_name, status, log, datetime.now().isoformat()))
            conn.commit()
        except Exception as e:
            logger.error(f"save_install_log error: {e}", exc_info=True)
        finally:
            conn.close()

def attempt_install_pip(module_name, message, manual_request=False):
    package_name = TELEGRAM_MODULES.get(module_name.lower(), module_name)
    if package_name is None:
        return False, "Core module - no installation needed"
    try:
        bot.reply_to(message, f"🐍 Installing `{package_name}` (for `{module_name}`)...", parse_mode='Markdown')
        command = [sys.executable, '-m', 'pip', 'install', package_name]
        result = subprocess.run(command, capture_output=True, text=True, check=False,
                                encoding='utf-8', errors='ignore')
        if result.returncode == 0:
            bot.reply_to(message, f"✅ `{package_name}` installed.", parse_mode='Markdown')
            save_install_log(message.from_user.id, module_name, package_name, "success", result.stdout or "")
            return True, result.stdout or ""
        else:
            err = (result.stderr or result.stdout or "")[:3500]
            bot.reply_to(message, f"❌ Failed to install `{package_name}`:\n```\n{err}\n```", parse_mode='Markdown')
            save_install_log(message.from_user.id, module_name, package_name, "failed", err)
            return False, err
    except Exception as e:
        bot.reply_to(message, f"❌ Install error: {e}")
        save_install_log(message.from_user.id, module_name, package_name, "error", str(e))
        return False, str(e)

def attempt_install_npm(module_name, user_folder, message, manual_request=False):
    try:
        bot.reply_to(message, f"🟠 Installing Node package `{module_name}`...", parse_mode='Markdown')
        result = subprocess.run(['npm', 'install', module_name], capture_output=True, text=True,
                                check=False, cwd=user_folder, encoding='utf-8', errors='ignore')
        if result.returncode == 0:
            bot.reply_to(message, f"✅ Node package `{module_name}` installed.", parse_mode='Markdown')
            save_install_log(message.from_user.id, module_name, module_name, "success", result.stdout or "")
            return True, result.stdout or ""
        else:
            err = (result.stderr or result.stdout or "")[:3500]
            bot.reply_to(message, f"❌ Failed `{module_name}`:\n```\n{err}\n```", parse_mode='Markdown')
            save_install_log(message.from_user.id, module_name, module_name, "failed", err)
            return False, err
    except FileNotFoundError:
        bot.reply_to(message, "❌ 'npm' not found.")
        return False, "npm not found"
    except Exception as e:
        bot.reply_to(message, f"❌ Install error: {e}")
        return False, str(e)


def manual_install_module_init(message):
    user_id = message.from_user.id
    if is_user_banned(user_id):
        bot.reply_to(message, "❌ You are banned.")
        return
    is_subscribed, not_joined = check_mandatory_subscription(user_id)
    if not is_subscribed and user_id not in admin_ids:
        msg, markup = create_subscription_check_message(not_joined)
        bot.reply_to(message, msg, reply_markup=markup, parse_mode='Markdown')
        return
    if bot_locked and user_id not in admin_ids:
        bot.reply_to(message, "⚠️ Bot locked.")
        return
    msg = bot.reply_to(message, "📦 Send module name (e.g. `requests`)\nFor Node.js: `npm:module_name`\n/cancel to cancel")
    bot.register_next_step_handler(msg, process_manual_install_module)

def process_manual_install_module(message):
    user_id = message.from_user.id
    if is_user_banned(user_id):
        bot.reply_to(message, "❌ You are banned.")
        return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled.")
        return
    module_name = message.text.strip()
    if module_name.lower().startswith('npm:'):
        module_name = module_name[4:].strip()
        user_folder = get_user_folder(user_id)
        attempt_install_npm(module_name, user_folder, message, manual_request=True)
    else:
        attempt_install_pip(module_name, message, manual_request=True)


# --- Database save/remove for files/users ---
def save_user_file(user_id, file_name, file_type='py'):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('INSERT OR REPLACE INTO user_files (user_id, file_name, file_type) VALUES (?, ?, ?)',
                      (user_id, file_name, file_type))
            conn.commit()
            user_files[user_id] = [f for f in user_files.get(user_id, []) if f[0] != file_name]
            user_files[user_id].append((file_name, file_type))
        except Exception as e:
            logger.error(f"save_user_file error: {e}", exc_info=True)
        finally:
            conn.close()

def remove_user_file_db(user_id, file_name):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('DELETE FROM user_files WHERE user_id = ? AND file_name = ?', (user_id, file_name))
            conn.commit()
            if user_id in user_files:
                user_files[user_id] = [f for f in user_files[user_id] if f[0] != file_name]
                if not user_files[user_id]:
                    del user_files[user_id]
        except Exception as e:
            logger.error(f"remove_user_file_db error: {e}", exc_info=True)
        finally:
            conn.close()

def add_active_user(user_id):
    active_users.add(user_id)
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            now = datetime.now().isoformat()
            c.execute('INSERT OR REPLACE INTO active_users (user_id, join_date, last_seen) VALUES (?, ?, ?)',
                      (user_id, now, now))
            conn.commit()
        except Exception as e:
            logger.error(f"add_active_user error: {e}", exc_info=True)
        finally:
            conn.close()

def save_subscription(user_id, expiry):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('INSERT OR REPLACE INTO subscriptions (user_id, expiry) VALUES (?, ?)',
                      (user_id, expiry.isoformat()))
            conn.commit()
            user_subscriptions[user_id] = {'expiry': expiry}
        except Exception as e:
            logger.error(f"save_subscription error: {e}", exc_info=True)
        finally:
            conn.close()

def remove_subscription_db(user_id):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('DELETE FROM subscriptions WHERE user_id = ?', (user_id,))
            conn.commit()
            user_subscriptions.pop(user_id, None)
        except Exception as e:
            logger.error(f"remove_subscription_db error: {e}", exc_info=True)
        finally:
            conn.close()

def add_admin_db(admin_id, added_by):
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('INSERT OR IGNORE INTO admins (user_id, added_by, added_date) VALUES (?, ?, ?)',
                      (admin_id, added_by, datetime.now().isoformat()))
            conn.commit()
            admin_ids.add(admin_id)
        except Exception as e:
            logger.error(f"add_admin_db error: {e}", exc_info=True)
        finally:
            conn.close()

def remove_admin_db(admin_id):
    if admin_id == OWNER_ID:
        return False
    with DB_LOCK:
        conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
        c = conn.cursor()
        try:
            c.execute('DELETE FROM admins WHERE user_id = ?', (admin_id,))
            conn.commit()
            removed = c.rowcount > 0
            if removed:
                admin_ids.discard(admin_id)
            return removed
        except Exception as e:
            logger.error(f"remove_admin_db error: {e}", exc_info=True)
            return False
        finally:
            conn.close()


# --- Menus ---
def create_main_menu_inline(user_id):
    markup = types.InlineKeyboardMarkup(row_width=2)
    buttons = [
        types.InlineKeyboardButton('📢 Updates Channel', url=f'https://t.me/{UPDATE_CHANNEL.replace("@", "")}'),
        types.InlineKeyboardButton('📤 Upload File', callback_data='upload'),
        types.InlineKeyboardButton('📂 Check Files', callback_data='check_files'),
        types.InlineKeyboardButton('⚡ Bot Speed', callback_data='speed'),
        types.InlineKeyboardButton('📦 Manual Install', callback_data='manual_install'),
        types.InlineKeyboardButton('📞 Contact Owner', url=f'https://t.me/{YOUR_USERNAME.replace("@", "")}')
    ]
    if user_id in admin_ids:
        admin_buttons = [
            types.InlineKeyboardButton('💳 Subscriptions', callback_data='subscription'),
            types.InlineKeyboardButton('📊 Statistics', callback_data='stats'),
            types.InlineKeyboardButton('🔒 Lock Bot' if not bot_locked else '🔓 Unlock Bot',
                                       callback_data='lock_bot' if not bot_locked else 'unlock_bot'),
            types.InlineKeyboardButton('📢 Broadcast', callback_data='broadcast'),
            types.InlineKeyboardButton('👑 Admin Panel', callback_data='admin_panel'),
            types.InlineKeyboardButton('🟢 Run All Scripts', callback_data='run_all_scripts'),
            types.InlineKeyboardButton('📢 Channel Add', callback_data='manage_mandatory_channels'),
            types.InlineKeyboardButton('👥 User Management', callback_data='user_management'),
            types.InlineKeyboardButton('🛠️ Admin Install', callback_data='admin_install'),
            types.InlineKeyboardButton('⚙️ Settings', callback_data='admin_settings')
        ]
        markup.add(buttons[0])
        markup.add(buttons[1], buttons[2])
        markup.add(buttons[3], admin_buttons[0])
        markup.add(admin_buttons[1], admin_buttons[3])
        markup.add(admin_buttons[2], admin_buttons[5])
        markup.add(admin_buttons[6], admin_buttons[8])
        markup.add(admin_buttons[7], admin_buttons[9])
        markup.add(admin_buttons[4])
        markup.add(buttons[5])
    else:
        markup.add(buttons[0])
        markup.add(buttons[1], buttons[2])
        markup.add(buttons[3], buttons[4])
        markup.add(types.InlineKeyboardButton('📊 Statistics', callback_data='stats'))
        markup.add(buttons[5])
    return markup

def create_reply_keyboard_main_menu(user_id):
    markup = types.ReplyKeyboardMarkup(resize_keyboard=True, row_width=2)
    layout = ADMIN_COMMAND_BUTTONS_LAYOUT_USER_SPEC if user_id in admin_ids else COMMAND_BUTTONS_LAYOUT_USER_SPEC
    for row_buttons_text in layout:
        markup.add(*[types.KeyboardButton(text) for text in row_buttons_text])
    return markup

def create_control_buttons(script_owner_id, file_name, is_running=True):
    markup = types.InlineKeyboardMarkup(row_width=2)
    if is_running:
        markup.row(
            types.InlineKeyboardButton("🔴 Stop", callback_data=f'stop_{script_owner_id}_{file_name}'),
            types.InlineKeyboardButton("🔄 Restart", callback_data=f'restart_{script_owner_id}_{file_name}')
        )
        markup.row(
            types.InlineKeyboardButton("🗑️ Delete", callback_data=f'delete_{script_owner_id}_{file_name}'),
            types.InlineKeyboardButton("📜 Logs", callback_data=f'logs_{script_owner_id}_{file_name}')
        )
    else:
        markup.row(
            types.InlineKeyboardButton("🟢 Start", callback_data=f'start_{script_owner_id}_{file_name}'),
            types.InlineKeyboardButton("🗑️ Delete", callback_data=f'delete_{script_owner_id}_{file_name}')
        )
        markup.row(types.InlineKeyboardButton("📜 View Logs", callback_data=f'logs_{script_owner_id}_{file_name}'))
    markup.add(types.InlineKeyboardButton("🔙 Back to Files", callback_data='check_files'))
    return markup

def create_admin_panel():
    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.row(
        types.InlineKeyboardButton('➕ Add Admin', callback_data='add_admin'),
        types.InlineKeyboardButton('➖ Remove Admin', callback_data='remove_admin')
    )
    markup.row(types.InlineKeyboardButton('📋 List Admins', callback_data='list_admins'))
    markup.row(types.InlineKeyboardButton('🔙 Back to Main', callback_data='back_to_main'))
    return markup

def create_user_management_menu():
    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.row(
        types.InlineKeyboardButton('🚫 Ban User', callback_data='ban_user'),
        types.InlineKeyboardButton('✅ Unban User', callback_data='unban_user')
    )
    markup.row(
        types.InlineKeyboardButton('📊 User Info', callback_data='user_info'),
        types.InlineKeyboardButton('👥 All Users', callback_data='all_users')
    )
    markup.row(
        types.InlineKeyboardButton('🔧 Set User Limit', callback_data='set_user_limit'),
        types.InlineKeyboardButton('🗑️ Remove User Limit', callback_data='remove_user_limit')
    )
    markup.row(types.InlineKeyboardButton('🔙 Back to Main', callback_data='back_to_main'))
    return markup

def create_subscription_menu():
    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.row(
        types.InlineKeyboardButton('➕ Add Subscription', callback_data='add_subscription'),
        types.InlineKeyboardButton('➖ Remove Subscription', callback_data='remove_subscription')
    )
    markup.row(types.InlineKeyboardButton('🔍 Check Subscription', callback_data='check_subscription'))
    markup.row(types.InlineKeyboardButton('🔙 Back to Main', callback_data='back_to_main'))
    return markup

def create_admin_settings_menu():
    markup = types.InlineKeyboardMarkup(row_width=2)
    markup.row(
        types.InlineKeyboardButton('📊 System Info', callback_data='system_info'),
        types.InlineKeyboardButton('📈 Bot Performance', callback_data='bot_performance')
    )
    markup.row(
        types.InlineKeyboardButton('🧹 Cleanup Files', callback_data='cleanup_files'),
        types.InlineKeyboardButton('📋 Installation Logs', callback_data='install_logs')
    )
    markup.row(types.InlineKeyboardButton('🔙 Back to Main', callback_data='back_to_main'))
    return markup


# --- File Handling ---
def handle_zip_file(downloaded_file_content, file_name_zip, message):
    user_id = message.from_user.id
    user_folder = get_user_folder(user_id)
    temp_dir = None
    try:
        temp_dir = tempfile.mkdtemp(prefix=f"user_{user_id}_zip_")
        zip_path = os.path.join(temp_dir, file_name_zip)
        with open(zip_path, 'wb') as f:
            f.write(downloaded_file_content)

        is_safe, security_msg = scan_zip_security(zip_path)
        if not is_safe:
            security_warning_msg = (f"🚨 **File needs approval**\n\n👤 User: `{user_id}`\n"
                                    f"📁 File: `{file_name_zip}`\n⚠️ Reason: {security_msg}")
            markup = types.InlineKeyboardMarkup()
            markup.row(
                types.InlineKeyboardButton("✅ Approve", callback_data=f"approve_zip_{user_id}_{file_name_zip}"),
                types.InlineKeyboardButton("❌ Reject", callback_data=f"reject_zip_{user_id}_{file_name_zip}")
            )
            for admin_id in admin_ids:
                try: bot.send_message(admin_id, security_warning_msg, reply_markup=markup, parse_mode='Markdown')
                except Exception as e: logger.error(f"Failed to notify admin {admin_id}: {e}")
            pending_zip_files.setdefault(user_id, {})[file_name_zip] = downloaded_file_content
            bot.reply_to(message, "⏳ File under security review. You will be notified.")
            return

        process_zip_file(zip_path, user_id, user_folder, file_name_zip, message, temp_dir)
    except Exception as e:
        logger.error(f"❌ Error processing zip: {e}", exc_info=True)
        bot.reply_to(message, f"❌ Error processing zip: {e}")
    finally:
        if temp_dir and os.path.exists(temp_dir):
            try: shutil.rmtree(temp_dir)
            except Exception: pass

def process_zip_file(zip_path, user_id, user_folder, file_name_zip, message, temp_dir=None):
    cleanup_temp = False
    if temp_dir is None:
        temp_dir = tempfile.mkdtemp(prefix=f"user_{user_id}_zip_")
        cleanup_temp = True
    try:
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            for member in zip_ref.infolist():
                member_path = os.path.abspath(os.path.join(temp_dir, member.filename))
                if not member_path.startswith(os.path.abspath(temp_dir)):
                    raise zipfile.BadZipFile(f"Zip has unsafe path: {member.filename}")
            zip_ref.extractall(temp_dir)

        extracted_items = os.listdir(temp_dir)
        py_files = [f for f in extracted_items if f.endswith('.py')]
        js_files = [f for f in extracted_items if f.endswith('.js')]
        req_file = 'requirements.txt' if 'requirements.txt' in extracted_items else None
        pkg_json = 'package.json' if 'package.json' in extracted_items else None

        if req_file:
            req_path = os.path.join(temp_dir, req_file)
            bot.reply_to(message, f"🔄 Installing Python deps from `{req_file}`...")
            try:
                result = subprocess.run([sys.executable, '-m', 'pip', 'install', '-r', req_path],
                                        capture_output=True, text=True, check=True,
                                        encoding='utf-8', errors='ignore')
                bot.reply_to(message, f"✅ Python deps installed.")
            except subprocess.CalledProcessError as e:
                err = (e.stderr or e.stdout or "")[:3500]
                bot.reply_to(message, f"❌ pip failed:\n```\n{err}\n```", parse_mode='Markdown')
                return

        if pkg_json:
            bot.reply_to(message, f"🔄 Installing Node deps from `{pkg_json}`...")
            try:
                result = subprocess.run(['npm', 'install'], capture_output=True, text=True,
                                        check=True, cwd=temp_dir, encoding='utf-8', errors='ignore')
                bot.reply_to(message, f"✅ Node deps installed.")
            except FileNotFoundError:
                bot.reply_to(message, "❌ 'npm' not found.")
                return
            except subprocess.CalledProcessError as e:
                err = (e.stderr or e.stdout or "")[:3500]
                bot.reply_to(message, f"❌ npm failed:\n```\n{err}\n```", parse_mode='Markdown')
                return

        main_script_name = None
        file_type = None
        preferred_py = ['main.py', 'bot.py', 'app.py']
        preferred_js = ['index.js', 'main.js', 'bot.js', 'app.js']
        for p in preferred_py:
            if p in py_files:
                main_script_name = p; file_type = 'py'; break
        if not main_script_name:
            for p in preferred_js:
                if p in js_files:
                    main_script_name = p; file_type = 'js'; break
        if not main_script_name:
            if py_files:
                main_script_name = py_files[0]; file_type = 'py'
            elif js_files:
                main_script_name = js_files[0]; file_type = 'js'
        if not main_script_name:
            bot.reply_to(message, "❌ No `.py` or `.js` script found in archive!")
            return

        for item_name in os.listdir(temp_dir):
            src_path = os.path.join(temp_dir, item_name)
            dest_path = os.path.join(user_folder, item_name)
            if os.path.isdir(dest_path): shutil.rmtree(dest_path)
            elif os.path.exists(dest_path): os.remove(dest_path)
            shutil.move(src_path, dest_path)

        save_user_file(user_id, main_script_name, file_type)
        main_script_path = os.path.join(user_folder, main_script_name)
        bot.reply_to(message, f"✅ Files extracted. Starting `{main_script_name}`...", parse_mode='Markdown')

        if file_type == 'py':
            threading.Thread(target=run_script,
                             args=(main_script_path, user_id, user_folder, main_script_name, message)).start()
        else:
            threading.Thread(target=run_js_script,
                             args=(main_script_path, user_id, user_folder, main_script_name, message)).start()
    except Exception as e:
        logger.error(f"Error processing zip: {e}", exc_info=True)
        bot.reply_to(message, f"❌ Error processing zip: {e}")
    finally:
        if cleanup_temp and temp_dir and os.path.exists(temp_dir):
            try: shutil.rmtree(temp_dir)
            except Exception: pass

def handle_js_file(file_path, script_owner_id, user_folder, file_name, message):
    try:
        save_user_file(script_owner_id, file_name, 'js')
        threading.Thread(target=run_js_script,
                         args=(file_path, script_owner_id, user_folder, file_name, message)).start()
    except Exception as e:
        logger.error(f"❌ Error processing JS {file_name}: {e}", exc_info=True)
        bot.reply_to(message, f"❌ Error: {e}")

def handle_py_file(file_path, script_owner_id, user_folder, file_name, message):
    try:
        save_user_file(script_owner_id, file_name, 'py')
        threading.Thread(target=run_script,
                         args=(file_path, script_owner_id, user_folder, file_name, message)).start()
    except Exception as e:
        logger.error(f"❌ Error processing PY {file_name}: {e}", exc_info=True)
        bot.reply_to(message, f"❌ Error: {e}")


# --- Script Runners ---
def run_script(script_path, script_owner_id, user_folder, file_name, message_obj_for_reply, attempt=1):
    max_attempts = 2
    if attempt > max_attempts:
        bot.reply_to(message_obj_for_reply, f"❌ Failed after {max_attempts} attempts.")
        return
    script_key = f"{script_owner_id}_{file_name}"
    try:
        if not os.path.exists(script_path):
            bot.reply_to(message_obj_for_reply, f"❌ Script not found: `{file_name}`")
            remove_user_file_db(script_owner_id, file_name)
            return

        if attempt == 1:
            check_proc = None
            try:
                check_proc = subprocess.Popen([sys.executable, script_path], cwd=user_folder,
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                              text=True, encoding='utf-8', errors='ignore')
                stdout, stderr = check_proc.communicate(timeout=5)
                if check_proc.returncode != 0 and stderr:
                    match_py = re.search(r"ModuleNotFoundError: No module named '(.+?)'", stderr)
                    if match_py:
                        module_name = match_py.group(1).strip().strip("'\"")
                        success, _ = attempt_install_pip(module_name, message_obj_for_reply)
                        if success:
                            time.sleep(2)
                            threading.Thread(target=run_script,
                                             args=(script_path, script_owner_id, user_folder, file_name,
                                                   message_obj_for_reply, attempt + 1)).start()
                            return
                        return
                    bot.reply_to(message_obj_for_reply,
                                 f"❌ Pre-check error:\n```\n{stderr[:500]}\n```", parse_mode='Markdown')
                    return
            except subprocess.TimeoutExpired:
                if check_proc and check_proc.poll() is None:
                    check_proc.kill(); check_proc.communicate()
            except FileNotFoundError:
                bot.reply_to(message_obj_for_reply, f"❌ Python interpreter not found.")
                return
            except Exception as e:
                bot.reply_to(message_obj_for_reply, f"❌ Pre-check error: {e}")
                return
            finally:
                if check_proc and check_proc.poll() is None:
                    check_proc.kill(); check_proc.communicate()

        log_file_path = os.path.join(user_folder, f"{os.path.splitext(file_name)[0]}.log")
        log_file = open(log_file_path, 'w', encoding='utf-8', errors='ignore')
        try:
            startupinfo = None; creationflags = 0
            if os.name == 'nt':
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                startupinfo.wShowWindow = subprocess.SW_HIDE
            process = subprocess.Popen(
                [sys.executable, script_path], cwd=user_folder, stdout=log_file, stderr=log_file,
                stdin=subprocess.PIPE, startupinfo=startupinfo, creationflags=creationflags,
                encoding='utf-8', errors='ignore'
            )
            bot_scripts[script_key] = {
                'process': process, 'log_file': log_file, 'file_name': file_name,
                'chat_id': message_obj_for_reply.chat.id,
                'script_owner_id': script_owner_id,
                'start_time': datetime.now(), 'user_folder': user_folder,
                'type': 'py', 'script_key': script_key
            }
            bot.reply_to(message_obj_for_reply,
                         f"✅ Python script `{file_name}` started! (PID: {process.pid})")
        except Exception as e:
            if log_file and not log_file.closed: log_file.close()
            bot.reply_to(message_obj_for_reply, f"❌ Start error: {e}")
            bot_scripts.pop(script_key, None)
    except Exception as e:
        logger.error(f"run_script error: {e}", exc_info=True)
        bot.reply_to(message_obj_for_reply, f"❌ Error: {e}")
        if script_key in bot_scripts:
            kill_process_tree(bot_scripts[script_key])
            bot_scripts.pop(script_key, None)


def run_js_script(script_path, script_owner_id, user_folder, file_name, message_obj_for_reply, attempt=1):
    max_attempts = 2
    if attempt > max_attempts:
        bot.reply_to(message_obj_for_reply, f"❌ Failed after {max_attempts} attempts.")
        return
    script_key = f"{script_owner_id}_{file_name}"
    try:
        if not os.path.exists(script_path):
            bot.reply_to(message_obj_for_reply, f"❌ Script not found: `{file_name}`")
            remove_user_file_db(script_owner_id, file_name)
            return

        if attempt == 1:
            check_proc = None
            try:
                check_proc = subprocess.Popen(['node', script_path], cwd=user_folder,
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                              text=True, encoding='utf-8', errors='ignore')
                stdout, stderr = check_proc.communicate(timeout=5)
                if check_proc.returncode != 0 and stderr:
                    match_js = re.search(r"Cannot find module '(.+?)'", stderr)
                    if match_js:
                        module_name = match_js.group(1).strip().strip("'\"")
                        if not module_name.startswith('.') and not module_name.startswith('/'):
                            success, _ = attempt_install_npm(module_name, user_folder, message_obj_for_reply)
                            if success:
                                time.sleep(2)
                                threading.Thread(target=run_js_script,
                                                 args=(script_path, script_owner_id, user_folder, file_name,
                                                       message_obj_for_reply, attempt + 1)).start()
                                return
                            return
                    bot.reply_to(message_obj_for_reply,
                                 f"❌ Pre-check error:\n```\n{stderr[:500]}\n```", parse_mode='Markdown')
                    return
            except subprocess.TimeoutExpired:
                if check_proc and check_proc.poll() is None:
                    check_proc.kill(); check_proc.communicate()
            except FileNotFoundError:
                bot.reply_to(message_obj_for_reply, "❌ 'node' not found.")
                return
            except Exception as e:
                bot.reply_to(message_obj_for_reply, f"❌ Pre-check error: {e}")
                return
            finally:
                if check_proc and check_proc.poll() is None:
                    check_proc.kill(); check_proc.communicate()

        log_file_path = os.path.join(user_folder, f"{os.path.splitext(file_name)[0]}.log")
        log_file = open(log_file_path, 'w', encoding='utf-8', errors='ignore')
        try:
            startupinfo = None; creationflags = 0
            if os.name == 'nt':
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                startupinfo.wShowWindow = subprocess.SW_HIDE
            process = subprocess.Popen(
                ['node', script_path], cwd=user_folder, stdout=log_file, stderr=log_file,
                stdin=subprocess.PIPE, startupinfo=startupinfo, creationflags=creationflags,
                encoding='utf-8', errors='ignore'
            )
            bot_scripts[script_key] = {
                'process': process, 'log_file': log_file, 'file_name': file_name,
                'chat_id': message_obj_for_reply.chat.id,
                'script_owner_id': script_owner_id,
                'start_time': datetime.now(), 'user_folder': user_folder,
                'type': 'js', 'script_key': script_key
            }
            bot.reply_to(message_obj_for_reply,
                         f"✅ JS script `{file_name}` started! (PID: {process.pid})")
        except Exception as e:
            if log_file and not log_file.closed: log_file.close()
            bot.reply_to(message_obj_for_reply, f"❌ Start error: {e}")
            bot_scripts.pop(script_key, None)
    except Exception as e:
        logger.error(f"run_js_script error: {e}", exc_info=True)
        bot.reply_to(message_obj_for_reply, f"❌ Error: {e}")
        if script_key in bot_scripts:
            kill_process_tree(bot_scripts[script_key])
            bot_scripts.pop(script_key, None)


# --- Logic Functions ---
def _logic_send_welcome(message):
    user_id = message.from_user.id
    chat_id = message.chat.id
    user_name = message.from_user.first_name

    if is_user_banned(user_id):
        bot.send_message(chat_id, "❌ You are banned from using this bot.")
        return
    is_subscribed, not_joined = check_mandatory_subscription(user_id)
    if not is_subscribed and user_id not in admin_ids:
        msg, markup = create_subscription_check_message(not_joined)
        bot.send_message(chat_id, msg, reply_markup=markup, parse_mode='Markdown')
        return
    if bot_locked and user_id not in admin_ids:
        bot.send_message(chat_id, "⚠️ Bot locked. Try later.")
        return
    if user_id not in active_users:
        add_active_user(user_id)
        try:
            bot.send_message(OWNER_ID, f"🎉 New user!\n👤 {user_name}\n🆔 `{user_id}`", parse_mode='Markdown')
        except Exception: pass

    file_limit = get_user_file_limit(user_id)
    current_files = get_user_file_count(user_id)
    limit_str = str(file_limit) if file_limit != float('inf') else "Unlimited"
    expiry_info = ""
    if user_id == OWNER_ID:
        user_status = "👑 Owner"
    elif user_id in admin_ids:
        user_status = "🛡️ Admin"
    elif user_id in user_subscriptions:
        expiry_date = user_subscriptions[user_id].get('expiry')
        if expiry_date and expiry_date > datetime.now():
            user_status = "⭐ Premium"
            days_left = (expiry_date - datetime.now()).days
            expiry_info = f"\n⏳ Expires in: {days_left} days"
        else:
            user_status = "🆓 Free (Expired)"
            remove_subscription_db(user_id)
    else:
        user_status = "🆓 Free"

    text = (f"〽️ Welcome, {user_name}!\n\n🆔 Your ID: `{user_id}`\n"
            f"🔰 Status: {user_status}{expiry_info}\n"
            f"📁 Files: {current_files} / {limit_str}\n\n"
            f"🤖 Host & run Python (`.py`) or JS (`.js`) scripts.\n"
            f"   Upload single scripts or `.zip` archives.\n"
            f"📦 Manual module installation available\n\n👇 Use buttons or commands.")
    try:
        bot.send_message(chat_id, text, reply_markup=create_reply_keyboard_main_menu(user_id),
                         parse_mode='Markdown')
    except Exception as e:
        logger.error(f"welcome send error: {e}")

def _logic_updates_channel(message):
    markup = types.InlineKeyboardMarkup()
    markup.add(types.InlineKeyboardButton('📢 Updates Channel',
                                          url=f'https://t.me/{UPDATE_CHANNEL.replace("@", "")}'))
    bot.reply_to(message, "Visit our Updates Channel:", reply_markup=markup)

def _logic_upload_file(message):
    user_id = message.from_user.id
    if is_user_banned(user_id):
        bot.reply_to(message, "❌ You are banned.")
        return
    is_subscribed, not_joined = check_mandatory_subscription(user_id)
    if not is_subscribed and user_id not in admin_ids:
        msg, markup = create_subscription_check_message(not_joined)
        bot.reply_to(message, msg, reply_markup=markup, parse_mode='Markdown')
        return
    if bot_locked and user_id not in admin_ids:
        bot.reply_to(message, "⚠️ Bot locked, cannot accept files.")
        return
    file_limit = get_user_file_limit(user_id)
    current_files = get_user_file_count(user_id)
    if current_files >= file_limit:
        limit_str = str(file_limit) if file_limit != float('inf') else "Unlimited"
        bot.reply_to(message, f"⚠️ File limit ({current_files}/{limit_str}) reached.")
        return
    bot.reply_to(message, "📤 Send your `.py`, `.js`, or `.zip` file.")

def _logic_check_files(message):
    user_id = message.from_user.id
    if is_user_banned(user_id):
        bot.reply_to(message, "❌ You are banned.")
        return
    is_subscribed, not_joined = check_mandatory_subscription(user_id)
    if not is_subscribed and user_id not in admin_ids:
        msg, markup = create_subscription_check_message(not_joined)
        bot.reply_to(message, msg, reply_markup=markup, parse_mode='Markdown')
        return
    lst = user_files.get(user_id, [])
    if not lst:
        bot.reply_to(message, "📂 Your files:\n\n(No files yet)")
        return
    markup = types.InlineKeyboardMarkup(row_width=1)
    for file_name, file_type in sorted(lst):
        running = is_bot_running(user_id, file_name)
        icon = "🟢 Running" if running else "🔴 Stopped"
        markup.add(types.InlineKeyboardButton(f"{file_name} ({file_type}) - {icon}",
                                              callback_data=f'file_{user_id}_{file_name}'))
    bot.reply_to(message, "📂 Your files:\nClick to manage.", reply_markup=markup)

def _logic_bot_speed(message):
    user_id = message.from_user.id
    chat_id = message.chat.id
    if is_user_banned(user_id):
        bot.reply_to(message, "❌ You are banned.")
        return
    is_subscribed, not_joined = check_mandatory_subscription(user_id)
    if not is_subscribed and user_id not in admin_ids:
        msg, markup = create_subscription_check_message(not_joined)
        bot.reply_to(message, msg, reply_markup=markup, parse_mode='Markdown')
        return
    start = time.time()
    wait_msg = bot.reply_to(message, "🏃 Testing speed...")
    try:
        bot.send_chat_action(chat_id, 'typing')
        rt = round((time.time() - start) * 1000, 2)
        status = "🔓 Unlocked" if not bot_locked else "🔒 Locked"
        if user_id == OWNER_ID: level = "👑 Owner"
        elif user_id in admin_ids: level = "🛡️ Admin"
        elif user_id in user_subscriptions and user_subscriptions[user_id].get('expiry', datetime.min) > datetime.now():
            level = "⭐ Premium"
        else: level = "🆓 Free"
        bot.edit_message_text(f"⚡ Speed: {rt} ms\n🚦 Status: {status}\n👤 Level: {level}",
                              chat_id, wait_msg.message_id)
    except Exception as e:
        logger.error(f"speed error: {e}")
        bot.edit_message_text("❌ Speed test failed.", chat_id, wait_msg.message_id)

def _logic_contact_owner(message):
    markup = types.InlineKeyboardMarkup()
    markup.add(types.InlineKeyboardButton('📞 Contact Owner',
                                          url=f'https://t.me/{YOUR_USERNAME.replace("@", "")}'))
    bot.reply_to(message, "Click to contact Owner:", reply_markup=markup)

def _logic_manual_install(message):
    manual_install_module_init(message)

def _logic_help(message):
    text = """
🤖 **MASTER Hosting Bot Help**

**Basics:** /start /help /status
**Files:** Upload `.py`, `.js` or `.zip` (auto installs deps)
**Modules:** Auto + Manual install (📦 button)
**Admin:** User mgmt, subscriptions, broadcast, channels

**Support:** @RANDIAPEX
**Updates:** @RANDIAPEX
"""
    bot.reply_to(message, text, parse_mode='Markdown')

def _logic_subscriptions_panel(message):
    if message.from_user.id not in admin_ids:
        bot.reply_to(message, "⚠️ Admin only.")
        return
    bot.reply_to(message, "💳 Subscription Management", reply_markup=create_subscription_menu())

def _logic_statistics(message):
    user_id = message.from_user.id
    if is_user_banned(user_id):
        bot.reply_to(message, "❌ You are banned.")
        return
    is_subscribed, not_joined = check_mandatory_subscription(user_id)
    if not is_subscribed and user_id not in admin_ids:
        msg, markup = create_subscription_check_message(not_joined)
        bot.reply_to(message, msg, reply_markup=markup, parse_mode='Markdown')
        return
    total_users = len(active_users)
    total_files_records = sum(len(files) for files in user_files.values())
    running_bots_count = 0
    user_running_bots = 0
    for key, info in list(bot_scripts.items()):
        try:
            s_owner_id, _ = key.split('_', 1)
            if is_bot_running(int(s_owner_id), info['file_name']):
                running_bots_count += 1
                if int(s_owner_id) == user_id:
                    user_running_bots += 1
        except Exception:
            continue
    base = (f"📊 Bot Statistics\n\n👥 Users: {total_users}\n🚫 Banned: {len(banned_users)}\n"
            f"📂 File Records: {total_files_records}\n🟢 Active Bots: {running_bots_count}\n")
    if user_id in admin_ids:
        base += (f"🔒 Bot Status: {'🔴 Locked' if bot_locked else '🟢 Unlocked'}\n"
                 f"📢 Mandatory Channels: {len(mandatory_channels)}\n"
                 f"⚙️ Custom Limits: {len(user_limits)}\n"
                 f"🤖 Your Running Bots: {user_running_bots}")
    else:
        base += f"🤖 Your Running Bots: {user_running_bots}"
    bot.reply_to(message, base)

def _logic_broadcast_init(message):
    if message.from_user.id not in admin_ids:
        bot.reply_to(message, "⚠️ Admin only.")
        return
    msg = bot.reply_to(message, "📢 Send message to broadcast.\n/cancel to abort.")
    bot.register_next_step_handler(msg, process_broadcast_message)

def process_broadcast_message(message):
    if message.from_user.id not in admin_ids:
        return
    if message.text and message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Broadcast cancelled.")
        return
    sent = 0; failed = 0
    for uid in list(active_users):
        try:
            bot.send_message(uid, message.text or "(non-text message)")
            sent += 1
        except Exception:
            failed += 1
        time.sleep(0.05)
    bot.reply_to(message, f"✅ Broadcast done.\nSent: {sent}\nFailed: {failed}")

def _logic_toggle_lock_bot(message):
    if message.from_user.id not in admin_ids:
        bot.reply_to(message, "⚠️ Admin only.")
        return
    global bot_locked
    bot_locked = not bot_locked
    bot.reply_to(message, f"🔒 Bot has been {'locked' if bot_locked else 'unlocked'}.")

def _logic_admin_panel(message):
    if message.from_user.id not in admin_ids:
        bot.reply_to(message, "⚠️ Admin only.")
        return
    bot.reply_to(message, "👑 Admin Panel", reply_markup=create_admin_panel())

def _logic_user_management(message):
    if message.from_user.id not in admin_ids:
        bot.reply_to(message, "⚠️ Admin only.")
        return
    bot.reply_to(message, "👥 User Management", reply_markup=create_user_management_menu())

def _logic_admin_settings(message):
    if message.from_user.id not in admin_ids:
        bot.reply_to(message, "⚠️ Admin only.")
        return
    bot.reply_to(message, "⚙️ Admin Settings", reply_markup=create_admin_settings_menu())

def _logic_run_all_scripts(message_or_call):
    if isinstance(message_or_call, telebot.types.Message):
        admin_user_id = message_or_call.from_user.id
        admin_chat_id = message_or_call.chat.id
        reply_func = lambda text, **kw: bot.reply_to(message_or_call, text, **kw)
        admin_msg = message_or_call
    else:
        admin_user_id = message_or_call.from_user.id
        admin_chat_id = message_or_call.message.chat.id
        bot.answer_callback_query(message_or_call.id)
        reply_func = lambda text, **kw: bot.send_message(admin_chat_id, text, **kw)
        admin_msg = message_or_call.message
    if admin_user_id not in admin_ids:
        reply_func("⚠️ Admin only.")
        return
    reply_func("⏳ Starting all user scripts...")
    started = 0; attempted_users = 0; skipped = 0; errs = []
    snapshot = dict(user_files)
    for target_uid, files in snapshot.items():
        if not files: continue
        attempted_users += 1
        user_folder = get_user_folder(target_uid)
        for file_name, file_type in files:
            if not is_bot_running(target_uid, file_name):
                path = os.path.join(user_folder, file_name)
                if os.path.exists(path):
                    try:
                        if file_type == 'py':
                            threading.Thread(target=run_script,
                                             args=(path, target_uid, user_folder, file_name, admin_msg)).start()
                            started += 1
                        elif file_type == 'js':
                            threading.Thread(target=run_js_script,
                                             args=(path, target_uid, user_folder, file_name, admin_msg)).start()
                            started += 1
                        else:
                            skipped += 1
                            errs.append(f"`{file_name}` (unknown type)")
                        time.sleep(0.7)
                    except Exception as e:
                        skipped += 1
                        errs.append(f"`{file_name}` ({e})")
                else:
                    skipped += 1
                    errs.append(f"`{file_name}` (missing file)")
    msg = (f"✅ Run-all done.\n▶️ Started: {started}\n👥 Users: {attempted_users}\n")
    if skipped:
        msg += f"⚠️ Skipped/Errors: {skipped}\n" + "\n".join(f"  - {e}" for e in errs[:5])
    reply_func(msg, parse_mode='Markdown')

def _logic_manage_mandatory_channels(message):
    if message.from_user.id not in admin_ids:
        bot.reply_to(message, "⚠️ Admin only.")
        return
    bot.reply_to(message, "📢 Manage Mandatory Channels", reply_markup=create_mandatory_channels_menu())

def _logic_admin_install(message):
    if message.from_user.id not in admin_ids:
        bot.reply_to(message, "⚠️ Admin only.")
        return
    msg = bot.reply_to(message, "🛠️ Send `user_id module_name`\nExample: `12345678 requests`\n/cancel to cancel",
                       parse_mode='Markdown')
    bot.register_next_step_handler(msg, process_admin_install)

def process_admin_install(message):
    admin_id = message.from_user.id
    if admin_id not in admin_ids:
        bot.reply_to(message, "⚠️ Not authorized.")
        return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled.")
        return
    try:
        parts = message.text.split()
        if len(parts) < 2:
            bot.reply_to(message, "⚠️ Format: `user_id module_name`", parse_mode='Markdown')
            return
        user_id = int(parts[0])
        module_name = ' '.join(parts[1:])
        if module_name.lower().startswith('npm:'):
            module_name = module_name[4:].strip()
            user_folder = get_user_folder(user_id)
            success, _ = attempt_install_npm(module_name, user_folder, message, manual_request=True)
        else:
            success, _ = attempt_install_pip(module_name, message, manual_request=True)
        if success:
            try: bot.send_message(user_id, f"📦 Admin installed `{module_name}` for you.")
            except Exception: pass
    except ValueError:
        bot.reply_to(message, "⚠️ Invalid user ID.")
    except Exception as e:
        logger.error(f"admin install error: {e}", exc_info=True)
        bot.reply_to(message, f"❌ {e}")


# --- Command Handlers ---
@bot.message_handler(commands=['start', 'help'])
def command_send_welcome(message):
    if message.text == '/help':
        _logic_help(message)
    else:
        _logic_send_welcome(message)

@bot.message_handler(commands=['status'])
def command_show_status(message):
    _logic_statistics(message)

# --- Reply keyboard text handler ---
BUTTON_TEXT_TO_LOGIC = {
    "📢 Updates Channel": _logic_updates_channel,
    "📤 Upload File": _logic_upload_file,
    "📂 Check Files": _logic_check_files,
    "⚡ Bot Speed": _logic_bot_speed,
    "📞 Contact Owner": _logic_contact_owner,
    "📊 Statistics": _logic_statistics,
    "💳 Subscriptions": _logic_subscriptions_panel,
    "📢 Broadcast": _logic_broadcast_init,
    "🔒 Lock Bot": _logic_toggle_lock_bot,
    "🟢 Running All Code": _logic_run_all_scripts,
    "👑 Admin Panel": _logic_admin_panel,
    "📢 Channel Add": _logic_manage_mandatory_channels,
    "👥 User Management": _logic_user_management,
    "🛠️ Manual Install": _logic_manual_install,
    "⚙️ Settings": _logic_admin_settings,
    "📦 Manual Install": _logic_manual_install,
    "🆘 Help": _logic_help,
}

@bot.message_handler(func=lambda m: m.text in BUTTON_TEXT_TO_LOGIC)
def handle_button_text(message):
    BUTTON_TEXT_TO_LOGIC[message.text](message)


# --- File upload handler ---
@bot.message_handler(content_types=['document'])
def handle_document(message):
    user_id = message.from_user.id
    if is_user_banned(user_id):
        bot.reply_to(message, "❌ You are banned.")
        return
    is_subscribed, not_joined = check_mandatory_subscription(user_id)
    if not is_subscribed and user_id not in admin_ids:
        msg, markup = create_subscription_check_message(not_joined)
        bot.reply_to(message, msg, reply_markup=markup, parse_mode='Markdown')
        return
    if bot_locked and user_id not in admin_ids:
        bot.reply_to(message, "⚠️ Bot locked, cannot accept files.")
        return
    file_limit = get_user_file_limit(user_id)
    current_files = get_user_file_count(user_id)
    if current_files >= file_limit:
        limit_str = str(file_limit) if file_limit != float('inf') else "Unlimited"
        bot.reply_to(message, f"⚠️ File limit reached ({current_files}/{limit_str}).")
        return

    doc = message.document
    file_name = doc.file_name
    if not file_name:
        bot.reply_to(message, "❌ File has no name.")
        return
    ext = os.path.splitext(file_name)[1].lower()
    if ext not in ['.py', '.js', '.zip']:
        bot.reply_to(message, "❌ Only `.py`, `.js`, or `.zip` allowed.")
        return
    if doc.file_size > SECURITY_CONFIG['max_file_size']:
        bot.reply_to(message, "❌ File too large (max 20MB).")
        return

    try:
        file_info = bot.get_file(doc.file_id)
        downloaded = bot.download_file(file_info.file_path)
    except Exception as e:
        bot.reply_to(message, f"❌ Download error: {e}")
        return

    if ext == '.zip':
        handle_zip_file(downloaded, file_name, message)
        return

    # Single .py / .js
    user_folder = get_user_folder(user_id)
    file_path = os.path.join(user_folder, file_name)
    try:
        with open(file_path, 'wb') as f:
            f.write(downloaded)
    except Exception as e:
        bot.reply_to(message, f"❌ Save error: {e}")
        return

    is_safe, reason = check_code_security(file_path, ext)
    if not is_safe:
        try: os.remove(file_path)
        except Exception: pass
        # Send to admin for approval
        warning = (f"🚨 **File needs approval**\n\n👤 User: `{user_id}`\n📁 File: `{file_name}`\n"
                   f"⚠️ Reason: {reason}")
        markup = types.InlineKeyboardMarkup()
        markup.row(
            types.InlineKeyboardButton("✅ Approve", callback_data=f"approve_file_{user_id}_{file_name}"),
            types.InlineKeyboardButton("❌ Reject", callback_data=f"reject_file_{user_id}_{file_name}")
        )
        # store pending content
        pending_zip_files.setdefault(user_id, {})[file_name] = downloaded
        for admin_id in admin_ids:
            try: bot.send_message(admin_id, warning, reply_markup=markup, parse_mode='Markdown')
            except Exception as e: logger.error(f"notify admin failed: {e}")
        bot.reply_to(message, "⏳ File under security review. You will be notified.")
        return

    if ext == '.py':
        handle_py_file(file_path, user_id, user_folder, file_name, message)
    else:
        handle_js_file(file_path, user_id, user_folder, file_name, message)


# --- Callback query handler ---
@bot.callback_query_handler(func=lambda call: True)
def handle_callback(call):
    try:
        data = call.data
        user_id = call.from_user.id

        # --- Main menu navigation ---
        if data == 'back_to_main':
            bot.edit_message_text("Main Menu",
                                  call.message.chat.id, call.message.message_id,
                                  reply_markup=create_main_menu_inline(user_id))
            return

        if data == 'upload':
            bot.answer_callback_query(call.id)
            _logic_upload_file(call.message)
            return

        if data == 'check_files':
            bot.answer_callback_query(call.id)
            _logic_check_files(call.message)
            return

        if data == 'speed':
            bot.answer_callback_query(call.id)
            _logic_bot_speed(call.message)
            return

        if data == 'stats':
            bot.answer_callback_query(call.id)
            _logic_statistics(call.message)
            return

        if data == 'manual_install':
            bot.answer_callback_query(call.id)
            _logic_manual_install(call.message)
            return

        if data == 'subscription':
            bot.answer_callback_query(call.id)
            if user_id not in admin_ids:
                bot.send_message(call.message.chat.id, "⚠️ Admin only.")
                return
            bot.send_message(call.message.chat.id, "💳 Subscription Management",
                             reply_markup=create_subscription_menu())
            return

        if data == 'broadcast':
            bot.answer_callback_query(call.id)
            _logic_broadcast_init(call.message)
            return

        if data in ('lock_bot', 'unlock_bot'):
            bot.answer_callback_query(call.id)
            _logic_toggle_lock_bot(call.message)
            return

        if data == 'run_all_scripts':
            _logic_run_all_scripts(call)
            return

        if data == 'admin_panel':
            bot.answer_callback_query(call.id)
            if user_id not in admin_ids:
                bot.send_message(call.message.chat.id, "⚠️ Admin only."); return
            bot.send_message(call.message.chat.id, "👑 Admin Panel", reply_markup=create_admin_panel())
            return

        if data == 'manage_mandatory_channels':
            bot.answer_callback_query(call.id)
            if user_id not in admin_ids:
                bot.send_message(call.message.chat.id, "⚠️ Admin only."); return
            bot.send_message(call.message.chat.id, "📢 Manage Mandatory Channels",
                             reply_markup=create_mandatory_channels_menu())
            return

        if data == 'user_management':
            bot.answer_callback_query(call.id)
            if user_id not in admin_ids:
                bot.send_message(call.message.chat.id, "⚠️ Admin only."); return
            bot.send_message(call.message.chat.id, "👥 User Management",
                             reply_markup=create_user_management_menu())
            return

        if data == 'admin_install':
            bot.answer_callback_query(call.id)
            _logic_admin_install(call.message)
            return

        if data == 'admin_settings':
            bot.answer_callback_query(call.id)
            if user_id not in admin_ids:
                bot.send_message(call.message.chat.id, "⚠️ Admin only."); return
            bot.send_message(call.message.chat.id, "⚙️ Admin Settings",
                             reply_markup=create_admin_settings_menu())
            return

        # --- File management ---
        if data.startswith('file_'):
            # file_<owner_id>_<file_name>
            parts = data.split('_', 2)
            if len(parts) < 3: return
            owner_id = int(parts[1]); file_name = parts[2]
            if user_id != owner_id and user_id not in admin_ids:
                bot.answer_callback_query(call.id, "Not your file.", show_alert=True); return
            running = is_bot_running(owner_id, file_name)
            bot.edit_message_text(f"📁 File: `{file_name}`\n👤 Owner: `{owner_id}`\n"
                                  f"Status: {'🟢 Running' if running else '🔴 Stopped'}",
                                  call.message.chat.id, call.message.message_id,
                                  reply_markup=create_control_buttons(owner_id, file_name, running),
                                  parse_mode='Markdown')
            return

        if data.startswith(('stop_', 'start_', 'restart_', 'delete_', 'logs_')):
            action, rest = data.split('_', 1)
            parts = rest.split('_', 1)
            if len(parts) < 2: return
            owner_id = int(parts[0]); file_name = parts[1]
            if user_id != owner_id and user_id not in admin_ids:
                bot.answer_callback_query(call.id, "Not allowed.", show_alert=True); return
            user_folder = get_user_folder(owner_id)
            file_path = os.path.join(user_folder, file_name)
            file_type = 'py'
            for fn, ft in user_files.get(owner_id, []):
                if fn == file_name:
                    file_type = ft; break

            if action == 'stop':
                key = f"{owner_id}_{file_name}"
                if key in bot_scripts:
                    kill_process_tree(bot_scripts[key])
                    bot_scripts.pop(key, None)
                    bot.answer_callback_query(call.id, "Stopped.")
                else:
                    bot.answer_callback_query(call.id, "Not running.")
                running = is_bot_running(owner_id, file_name)
                bot.edit_message_reply_markup(call.message.chat.id, call.message.message_id,
                                              reply_markup=create_control_buttons(owner_id, file_name, running))
                return

            if action == 'start':
                if is_bot_running(owner_id, file_name):
                    bot.answer_callback_query(call.id, "Already running.")
                    return
                bot.answer_callback_query(call.id, "Starting...")
                if file_type == 'py':
                    threading.Thread(target=run_script,
                                     args=(file_path, owner_id, user_folder, file_name, call.message)).start()
                else:
                    threading.Thread(target=run_js_script,
                                     args=(file_path, owner_id, user_folder, file_name, call.message)).start()
                return

            if action == 'restart':
                key = f"{owner_id}_{file_name}"
                if key in bot_scripts:
                    kill_process_tree(bot_scripts[key]); bot_scripts.pop(key, None)
                time.sleep(1)
                bot.answer_callback_query(call.id, "Restarting...")
                if file_type == 'py':
                    threading.Thread(target=run_script,
                                     args=(file_path, owner_id, user_folder, file_name, call.message)).start()
                else:
                    threading.Thread(target=run_js_script,
                                     args=(file_path, owner_id, user_folder, file_name, call.message)).start()
                return

            if action == 'delete':
                key = f"{owner_id}_{file_name}"
                if key in bot_scripts:
                    kill_process_tree(bot_scripts[key]); bot_scripts.pop(key, None)
                try:
                    if os.path.exists(file_path): os.remove(file_path)
                except Exception as e:
                    bot.answer_callback_query(call.id, f"Delete err: {e}"); return
                remove_user_file_db(owner_id, file_name)
                bot.answer_callback_query(call.id, "Deleted.")
                bot.edit_message_text("🗑️ File deleted.", call.message.chat.id, call.message.message_id,
                                      reply_markup=None)
                return

            if action == 'logs':
                log_path = os.path.join(user_folder, f"{os.path.splitext(file_name)[0]}.log")
                if not os.path.exists(log_path):
                    bot.answer_callback_query(call.id, "No logs yet.", show_alert=True); return
                try:
                    with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()[-3500:]
                except Exception as e:
                    bot.answer_callback_query(call.id, f"Log err: {e}"); return
                bot.answer_callback_query(call.id)
                try:
                    bot.send_message(call.message.chat.id, f"📜 Logs for `{file_name}`:\n```\n{content or '(empty)'}\n```",
                                     parse_mode='Markdown')
                except Exception:
                    bot.send_message(call.message.chat.id, f"Logs (raw):\n{content}")
                return

        # --- Approvals ---
        if data.startswith('approve_zip_') or data.startswith('reject_zip_') or \
           data.startswith('approve_file_') or data.startswith('reject_file_'):
            if user_id not in admin_ids:
                bot.answer_callback_query(call.id, "Admin only.", show_alert=True); return
            action = data.split('_')[0]
            rest = data[len(action) + 1:]  # strip "approve_"/"reject_"
            kind, rest2 = rest.split('_', 1)  # zip/file
            uid_str, fname = rest2.split('_', 1)
            target_uid = int(uid_str)

            bot.answer_callback_query(call.id, f"{action.capitalize()}d.")
            if action == 'reject':
                pending_zip_files.get(target_uid, {}).pop(fname, None)
                try: bot.send_message(target_uid, f"❌ File `{fname}` rejected by admin.")
                except Exception: pass
                return

            content = pending_zip_files.get(target_uid, {}).pop(fname, None)
            if content is None:
                bot.send_message(call.message.chat.id, "Content missing."); return
            user_folder = get_user_folder(target_uid)
            # Save to a temp path then process
            if fname.endswith('.zip'):
                temp_dir = tempfile.mkdtemp(prefix=f"appr_{target_uid}_")
                try:
                    zp = os.path.join(temp_dir, fname)
                    with open(zp, 'wb') as f: f.write(content)
                    process_zip_file(zp, target_uid, user_folder, fname, call.message, temp_dir)
                finally:
                    try: shutil.rmtree(temp_dir)
                    except Exception: pass
            else:
                fp = os.path.join(user_folder, fname)
                with open(fp, 'wb') as f: f.write(content)
                if fname.endswith('.py'):
                    handle_py_file(fp, target_uid, user_folder, fname, call.message)
                else:
                    handle_js_file(fp, target_uid, user_folder, fname, call.message)
            try: bot.send_message(target_uid, f"✅ File `{fname}` approved and processed.")
            except Exception: pass
            return

        # --- Mandatory channels ---
        if data == 'add_mandatory_channel':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id,
                                   "Send channel `@username` or `-100xxxx` (numeric id).\n/cancel to cancel.")
            bot.register_next_step_handler(msg, process_add_mandatory_channel)
            return

        if data == 'remove_mandatory_channel':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            if not mandatory_channels:
                bot.answer_callback_query(call.id, "No channels.", show_alert=True); return
            markup = types.InlineKeyboardMarkup(row_width=1)
            for cid, info in mandatory_channels.items():
                markup.add(types.InlineKeyboardButton(f"➖ {info.get('name', cid)}",
                                                      callback_data=f"rmchan_{cid}"))
            bot.edit_message_text("Select channel to remove:", call.message.chat.id,
                                  call.message.message_id, reply_markup=markup)
            return

        if data.startswith('rmchan_'):
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            cid = data[len('rmchan_'):]
            ok = remove_mandatory_channel_db(cid)
            bot.answer_callback_query(call.id, "Removed." if ok else "Not found.")
            return

        if data == 'list_mandatory_channels':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            if not mandatory_channels:
                bot.answer_callback_query(call.id, "No channels.", show_alert=True); return
            text = "📢 Mandatory Channels:\n\n"
            for cid, info in mandatory_channels.items():
                text += f"• {info.get('name', cid)} — `{cid}`\n"
            bot.send_message(call.message.chat.id, text, parse_mode='Markdown')
            return

        if data == 'check_subscription_status':
            is_sub, not_joined = check_mandatory_subscription(user_id)
            if is_sub:
                bot.answer_callback_query(call.id, "✅ Verified!")
                _logic_send_welcome(call.message)
            else:
                msg, markup = create_subscription_check_message(not_joined)
                bot.answer_callback_query(call.id, "❌ Still not joined.", show_alert=True)
            return

        # --- Subscriptions admin ---
        if data == 'add_subscription':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id days`\nExample: `12345678 30`\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_add_subscription)
            return

        if data == 'remove_subscription':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id` to remove subscription.\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_remove_subscription)
            return

        if data == 'check_subscription':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id` to check.\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_check_subscription)
            return

        # --- Admin panel ---
        if data == 'add_admin':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id` to add as admin.\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_add_admin)
            return

        if data == 'remove_admin':
            if user_id != OWNER_ID:
                bot.answer_callback_query(call.id, "Owner only.", show_alert=True); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id` to remove from admins.\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_remove_admin)
            return

        if data == 'list_admins':
            text = "👑 Admins:\n\n"
            for aid in admin_ids:
                text += f"• `{aid}`\n"
            bot.send_message(call.message.chat.id, text, parse_mode='Markdown')
            return

        # --- User management ---
        if data == 'ban_user':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id reason`\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_ban_user)
            return

        if data == 'unban_user':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id` to unban.\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_unban_user)
            return

        if data == 'user_info':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id` to view info.\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_user_info)
            return

        if data == 'all_users':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            text = f"👥 Total Users: {len(active_users)}\n\n"
            for uid in list(active_users)[:100]:
                text += f"• `{uid}`\n"
            bot.send_message(call.message.chat.id, text, parse_mode='Markdown')
            return

        if data == 'set_user_limit':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id limit`\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_set_user_limit)
            return

        if data == 'remove_user_limit':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            msg = bot.send_message(call.message.chat.id, "Send `user_id` to remove custom limit.\n/cancel to abort.")
            bot.register_next_step_handler(msg, process_remove_user_limit)
            return

        # --- Settings ---
        if data == 'system_info':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            try:
                vm = psutil.virtual_memory()
                disk = psutil.disk_usage('/')
                text = (f"🖥️ System Info\n\nCPU: {psutil.cpu_percent()}%\n"
                        f"RAM: {vm.used // (1024**2)} / {vm.total // (1024**2)} MB\n"
                        f"Disk: {disk.used // (1024**3)} / {disk.total // (1024**3)} GB")
            except Exception as e:
                text = f"System info error: {e}"
            bot.send_message(call.message.chat.id, text)
            return

        if data == 'bot_performance':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            try:
                proc = psutil.Process(os.getpid())
                mem = proc.memory_info().rss // (1024**2)
                cpu = proc.cpu_percent(interval=0.3)
                text = (f"📈 Bot Performance\n\nCPU: {cpu}%\nRAM: {mem} MB\n"
                        f"Threads: {threading.active_count()}\nBots running: {len(bot_scripts)}")
            except Exception as e:
                text = f"Perf error: {e}"
            bot.send_message(call.message.chat.id, text)
            return

        if data == 'cleanup_files':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            bot.answer_callback_query(call.id)
            cleaned = 0
            for item in os.listdir(UPLOAD_BOTS_DIR):
                path = os.path.join(UPLOAD_BOTS_DIR, item)
                try:
                    if os.path.isdir(path): shutil.rmtree(path)
                    else: os.remove(path)
                    cleaned += 1
                except Exception: pass
            bot.send_message(call.message.chat.id, f"🧹 Cleaned {cleaned} items (files list cleared on restart).")
            return

        if data == 'install_logs':
            if user_id not in admin_ids: bot.answer_callback_query(call.id, "Admin only."); return
            with DB_LOCK:
                conn = sqlite3.connect(DATABASE_PATH, check_same_thread=False)
                c = conn.cursor()
                try:
                    c.execute('SELECT user_id, module_name, status, install_date FROM install_logs ORDER BY id DESC LIMIT 30')
                    rows = c.fetchall()
                finally:
                    conn.close()
            if not rows:
                bot.send_message(call.message.chat.id, "No logs.")
                return
            text = "📋 Recent Installs:\n\n"
            for uid, mod, status, dt in rows:
                text += f"• `{uid}` {mod} — {status}\n"
            bot.send_message(call.message.chat.id, text, parse_mode='Markdown')
            return

        bot.answer_callback_query(call.id)
    except Exception as e:
        logger.error(f"callback error: {e}", exc_info=True)
        try: bot.answer_callback_query(call.id, "Error.")
        except Exception: pass


# --- Next-step handlers ---
def process_add_mandatory_channel(message):
    if message.from_user.id not in admin_ids:
        return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    text = message.text.strip()
    try:
        if text.startswith('@'):
            chat = bot.get_chat(text)
            cid = str(chat.id)
            uname = text.replace('@', '')
            name = chat.title or text
        else:
            cid = text
            chat = bot.get_chat(cid)
            uname = getattr(chat, 'username', '') or ''
            name = chat.title or cid
        save_mandatory_channel(cid, uname, name, message.from_user.id)
        bot.reply_to(message, f"✅ Added channel: {name} (`{cid}`)", parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Failed: {e}")

def process_add_subscription(message):
    if message.from_user.id not in admin_ids: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        parts = message.text.split()
        uid = int(parts[0]); days = int(parts[1])
        expiry = datetime.now() + timedelta(days=days)
        save_subscription(uid, expiry)
        bot.reply_to(message, f"✅ Subscription for `{uid}` until {expiry.strftime('%Y-%m-%d')}",
                     parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Format error: {e}")

def process_remove_subscription(message):
    if message.from_user.id not in admin_ids: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        uid = int(message.text.strip())
        remove_subscription_db(uid)
        bot.reply_to(message, f"✅ Removed subscription for `{uid}`", parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Error: {e}")

def process_check_subscription(message):
    if message.from_user.id not in admin_ids: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        uid = int(message.text.strip())
        if uid in user_subscriptions:
            exp = user_subscriptions[uid]['expiry']
            bot.reply_to(message, f"👤 `{uid}` — expires {exp.strftime('%Y-%m-%d %H:%M')}",
                         parse_mode='Markdown')
        else:
            bot.reply_to(message, f"👤 `{uid}` has no active subscription.", parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Error: {e}")

def process_add_admin(message):
    if message.from_user.id not in admin_ids: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        uid = int(message.text.strip())
        add_admin_db(uid, message.from_user.id)
        bot.reply_to(message, f"✅ Added admin `{uid}`", parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Error: {e}")

def process_remove_admin(message):
    if message.from_user.id != OWNER_ID: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        uid = int(message.text.strip())
        ok = remove_admin_db(uid)
        bot.reply_to(message, "✅ Removed." if ok else "❌ Could not remove (owner?).")
    except Exception as e:
        bot.reply_to(message, f"❌ Error: {e}")

def process_ban_user(message):
    if message.from_user.id not in admin_ids: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        parts = message.text.split(maxsplit=1)
        uid = int(parts[0])
        reason = parts[1] if len(parts) > 1 else "No reason"
        ban_user_db(uid, reason, message.from_user.id)
        bot.reply_to(message, f"🚫 Banned `{uid}`: {reason}", parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Error: {e}")

def process_unban_user(message):
    if message.from_user.id not in admin_ids: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        uid = int(message.text.strip())
        unban_user_db(uid)
        bot.reply_to(message, f"✅ Unbanned `{uid}`", parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Error: {e}")

def process_user_info(message):
    if message.from_user.id not in admin_ids: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        uid = int(message.text.strip())
        banned = "Yes" if uid in banned_users else "No"
        sub = user_subscriptions.get(uid, {}).get('expiry')
        sub_str = sub.strftime('%Y-%m-%d') if sub else "None"
        files = len(user_files.get(uid, []))
        limit = get_user_file_limit(uid)
        limit_str = str(limit) if limit != float('inf') else "Unlimited"
        bot.reply_to(message,
                     f"👤 User `{uid}`\n\n🚫 Banned: {banned}\n⭐ Sub: {sub_str}\n"
                     f"📁 Files: {files}/{limit_str}", parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Error: {e}")

def process_set_user_limit(message):
    if message.from_user.id not in admin_ids: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        parts = message.text.split()
        uid = int(parts[0]); limit = int(parts[1])
        set_user_limit_db(uid, limit, message.from_user.id)
        bot.reply_to(message, f"✅ Limit `{uid}` = {limit}", parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Error: {e}")

def process_remove_user_limit(message):
    if message.from_user.id not in admin_ids: return
    if message.text.lower() == '/cancel':
        bot.reply_to(message, "❌ Cancelled."); return
    try:
        uid = int(message.text.strip())
        remove_user_limit_db(uid)
        bot.reply_to(message, f"✅ Removed limit for `{uid}`", parse_mode='Markdown')
    except Exception as e:
        bot.reply_to(message, f"❌ Error: {e}")


# --- Cleanup on exit ---
def cleanup_on_exit():
    logger.info("Shutting down: stopping all running scripts...")
    for key, info in list(bot_scripts.items()):
        try: kill_process_tree(info)
        except Exception: pass
    logger.info("Cleanup done.")
atexit.register(cleanup_on_exit)


# --- Startup ---
if __name__ == "__main__":
    keep_alive()
    logger.info("🤖 MASTER HOSTING BOT starting...")
    while True:
        try:
            bot.infinity_polling(timeout=60, long_polling_timeout=30)
        except Exception as e:
            logger.error(f"Polling error: {e}", exc_info=True)
            time.sleep(5)