#!/usr/bin/env python3
"""Small, dependency-free reservation API for Ham-Otagh."""
from __future__ import annotations
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import date, datetime, timedelta, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent


def load_env_file(env_path: Path) -> None:
    """Load KEY=VALUE settings from .env without requiring third-party packages.

    Existing process environment variables take precedence over .env values.
    Blank lines, comments, optional `export`, and single/double quoted values
    are supported. This is intentionally a small dotenv reader for this app.
    """
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise SystemExit(f"ERROR: Cannot read env file {env_path}: {exc}")

    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()

        key, separator, raw_value = line.partition("=")
        key = key.strip()
        if not separator or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise SystemExit(f"ERROR: Invalid .env syntax at {env_path}:{line_number}")

        # Follow common dotenv behavior: values already supplied by the shell
        # or service manager are not overwritten by .env.
        if key in os.environ:
            continue

        value = raw_value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '\"'):
            quote = value[0]
            value = value[1:-1]
            if quote == '\"':
                value = value.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t").replace('\\\"', '\"').replace("\\\\", "\\")
        else:
            # Support trailing comments when the # is separated by whitespace.
            value = re.sub(r"\s+#.*$", "", value).rstrip()
        os.environ[key] = value


# Read the .env placed next to server.py automatically before app settings load.
load_env_file(BASE_DIR / ".env")

WEB_ROOT = Path(os.environ.get("WEB_ROOT", BASE_DIR / "web"))
DB_PATH = Path(os.environ.get("DB_PATH", BASE_DIR / "data" / "bookings.sqlite3"))
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8002"))
APP_ORIGIN = os.environ.get("APP_ORIGIN", "https://ham-otagh.mtdi.ir").rstrip("/")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin").strip().lower()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
SESSION_SECONDS = 7 * 24 * 60 * 60
PBKDF2_ITERATIONS = 310_000
MAX_BODY = 64 * 1024
PHONE_DIGIT_MAP = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")

DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds")


def db_connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA busy_timeout = 15000")
    return con


def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def password_matches(password: str, encoded: str) -> bool:
    try:
        algorithm, rounds, salt_hex, digest_hex = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        check = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds)).hex()
        return hmac.compare_digest(check, digest_hex)
    except (ValueError, TypeError):
        return False


def init_db() -> None:
    if not ADMIN_PASSWORD or len(ADMIN_PASSWORD) < 12:
        raise SystemExit("ERROR: ADMIN_PASSWORD must be configured and at least 12 characters long.")
    if not re.fullmatch(r"[a-z0-9_.-]{3,32}", ADMIN_USERNAME):
        raise SystemExit("ERROR: ADMIN_USERNAME must use 3-32 lowercase ASCII letters, digits, '.', '_' or '-'.")
    with db_connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user','admin')),
            approval_status TEXT NOT NULL DEFAULT 'pending' CHECK(approval_status IN ('pending','approved','rejected')),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS bookings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            day TEXT NOT NULL,
            name TEXT NOT NULL,
            title TEXT NOT NULL,
            phone TEXT NOT NULL,
            people_count INTEGER NOT NULL CHECK(people_count BETWEEN 1 AND 50),
            start_minute INTEGER NOT NULL CHECK(start_minute BETWEEN 0 AND 1439),
            end_minute INTEGER NOT NULL CHECK(end_minute BETWEEN 1 AND 1440),
            created_at TEXT NOT NULL,
            CHECK(start_minute < end_minute)
        );
        CREATE INDEX IF NOT EXISTS idx_bookings_day_start ON bookings(day, start_minute);
        CREATE INDEX IF NOT EXISTS idx_bookings_user ON bookings(user_id);
        CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
        """)
        # Upgrade policy: previously existing regular accounts also require administrator review.
        # Clear their old sessions so they must sign in again after approval.
        user_columns = {row["name"] for row in con.execute("PRAGMA table_info(users)").fetchall()}
        if "approval_status" not in user_columns:
            con.execute("ALTER TABLE users ADD COLUMN approval_status TEXT NOT NULL DEFAULT 'pending'")
            con.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE role='user')")
        # The environment-configured admin account is created/rotated on service start.
        con.execute("BEGIN IMMEDIATE")
        existing = con.execute("SELECT id FROM users WHERE username = ?", (ADMIN_USERNAME,)).fetchone()
        new_hash = password_hash(ADMIN_PASSWORD)
        if existing:
            con.execute("UPDATE users SET password_hash=?, role='admin', full_name=?, approval_status='approved' WHERE id=?",
                        (new_hash, "مدیر سامانه", existing["id"]))
        else:
            con.execute("INSERT INTO users(username,full_name,password_hash,role,approval_status,created_at) VALUES(?,?,?,?,?,?)",
                        (ADMIN_USERNAME, "مدیر سامانه", new_hash, "admin", "approved", iso_now()))
        con.execute("DELETE FROM sessions WHERE expires_at < ?", (iso_now(),))
        con.commit()


# In-process lockout: the persistent account is not changed after failed login attempts.
_login_attempts: dict[str, list[float]] = {}
_login_lock = __import__("threading").Lock()


def normalize_digits(value: str) -> str:
    return value.translate(PHONE_DIGIT_MAP)


def valid_iso_day(value: str) -> bool:
    try:
        return date.fromisoformat(value).isoformat() == value
    except (TypeError, ValueError):
        return False


def clean_text(value, field: str, minimum: int, maximum: int) -> str:
    if not isinstance(value, str):
        raise ApiError(400, f"فیلد «{field}» معتبر نیست.")
    value = " ".join(value.strip().split())
    if len(value) < minimum or len(value) > maximum:
        raise ApiError(400, f"طول فیلد «{field}» باید بین {minimum} تا {maximum} نویسه باشد.")
    if any(ord(c) < 32 for c in value):
        raise ApiError(400, f"فیلد «{field}» شامل نویسه نامعتبر است.")
    return value


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class Handler(BaseHTTPRequestHandler):
    server_version = "HamOtagh/1.0"

    def log_message(self, fmt, *args):
        # Keep routine requests out of console; service errors still go through systemd journal.
        pass

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def send_json(self, status: int, obj, headers: dict[str, str] | None = None):
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def read_json(self) -> dict:
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ApiError(400, "طول درخواست نامعتبر است.")
        if size < 1 or size > MAX_BODY:
            raise ApiError(413 if size > MAX_BODY else 400, "بدنه درخواست خالی یا بیش از حد بزرگ است.")
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise ApiError(415, "نوع محتوای درخواست باید JSON باشد.")
        try:
            data = json.loads(self.rfile.read(size))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise ApiError(400, "JSON درخواست قابل خواندن نیست.")
        if not isinstance(data, dict):
            raise ApiError(400, "ساختار درخواست معتبر نیست.")
        return data

    def ensure_same_origin(self):
        origin = self.headers.get("Origin")
        if origin and origin.rstrip("/") != APP_ORIGIN:
            raise ApiError(403, "درخواست از مبدأ مجاز ارسال نشده است.")
        host = self.headers.get("Host", "").split(":", 1)[0].lower()
        expected_host = urlparse(APP_ORIGIN).hostname
        if host and expected_host and host.lower() not in (expected_host.lower(), "127.0.0.1", "localhost"):
            raise ApiError(400, "میزبان درخواست معتبر نیست.")

    def current_user(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie.get("ham_session").value if cookie.get("ham_session") else ""
        except Exception:
            token = ""
        if not token or not re.fullmatch(r"[a-f0-9]{64}", token):
            return None
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with db_connect() as con:
            row = con.execute("""
                SELECT u.id,u.username,u.full_name,u.role,s.expires_at
                FROM sessions s JOIN users u ON u.id=s.user_id
                WHERE s.token_hash=? AND s.expires_at > ?
                  AND (u.role='admin' OR u.approval_status='approved')
            """, (digest, iso_now())).fetchone()
        return dict(row) if row else None

    def require_user(self, admin: bool = False):
        user = self.current_user()
        if not user:
            raise ApiError(401, "برای ادامه ابتدا وارد حساب کاربری شوید.")
        if admin and user["role"] != "admin":
            raise ApiError(403, "این عملیات فقط برای مدیر سامانه مجاز است.")
        return user

    def client_ip(self) -> str:
        # Trust X-Real-IP only because the app is intended to bind to loopback behind Nginx.
        return self.headers.get("X-Real-IP", self.client_address[0]).strip()[:80]

    def do_GET(self):
        parsed = urlparse(self.path)
        try:
            if parsed.path == "/api/health":
                return self.send_json(200, {"ok": True})
            if parsed.path == "/api/session":
                u = self.current_user()
                public = ({"id": u["id"], "username": u["username"], "full_name": u["full_name"], "role": u["role"]} if u else None)
                return self.send_json(200, {"user": public})
            if parsed.path == "/api/bookings":
                return self.get_bookings(parse_qs(parsed.query))
            if parsed.path == "/api/admin/users":
                return self.get_pending_users()
            if parsed.path == "/api/export":
                return self.export_csv(parse_qs(parsed.query))
            if parsed.path in ("/", "/index.html", "/ham-otagh.html"):
                return self.serve_frontend()
            if parsed.path == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_json(404, {"error": "مسیر درخواستی پیدا نشد."})
        except ApiError as e:
            self.send_json(e.status, {"error": e.message})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            self.send_json(500, {"error": "خطای داخلی سرور رخ داد."})

    def do_POST(self):
        parsed = urlparse(self.path)
        try:
            self.ensure_same_origin()
            if parsed.path == "/api/register":
                return self.register()
            if parsed.path == "/api/login":
                return self.login()
            if parsed.path == "/api/logout":
                return self.logout()
            if parsed.path == "/api/bookings":
                return self.create_booking()
            if parsed.path == "/api/admin/users/approval":
                return self.change_user_approval()
            self.send_json(404, {"error": "مسیر درخواستی پیدا نشد."})
        except ApiError as e:
            self.send_json(e.status, {"error": e.message})
        except (BrokenPipeError, ConnectionResetError):
            return
        except sqlite3.IntegrityError:
            self.send_json(409, {"error": "اطلاعات با یک حساب موجود تداخل دارد."})
        except Exception:
            self.send_json(500, {"error": "خطای داخلی سرور رخ داد."})

    def do_DELETE(self):
        try:
            self.ensure_same_origin()
            parsed = urlparse(self.path)
            if parsed.path != "/api/bookings":
                return self.send_json(404, {"error": "مسیر درخواستی پیدا نشد."})
            user = self.require_user()
            q = parse_qs(parsed.query)
            raw_id = q.get("id", [""])[0]
            if not raw_id.isdigit() or int(raw_id) <= 0:
                raise ApiError(400, "شناسه رزرو نامعتبر است.")
            with db_connect() as con:
                con.execute("BEGIN IMMEDIATE")
                booking = con.execute("SELECT id,user_id FROM bookings WHERE id=?", (int(raw_id),)).fetchone()
                if not booking:
                    con.rollback()
                    raise ApiError(404, "رزرو مورد نظر پیدا نشد.")
                if user["role"] != "admin" and booking["user_id"] != user["id"]:
                    con.rollback()
                    raise ApiError(403, "فقط صاحب رزرو یا مدیر سامانه می‌تواند آن را حذف کند.")
                con.execute("DELETE FROM bookings WHERE id=?", (int(raw_id),))
                con.commit()
            self.send_json(200, {"ok": True})
        except ApiError as e:
            self.send_json(e.status, {"error": e.message})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            self.send_json(500, {"error": "خطای داخلی سرور رخ داد."})

    def register(self):
        data = self.read_json()
        username = clean_text(data.get("username", ""), "نام کاربری", 3, 32).lower()
        if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
            raise ApiError(400, "نام کاربری باید ۳ تا ۳۲ نویسه انگلیسی، عدد یا . _ - باشد.")
        full_name = clean_text(data.get("full_name", ""), "نام و نام خانوادگی", 2, 100)
        password = data.get("password", "")
        if not isinstance(password, str) or len(password) < 10 or len(password) > 200:
            raise ApiError(400, "رمز عبور باید حداقل ۱۰ نویسه داشته باشد.")
        if username == ADMIN_USERNAME:
            raise ApiError(409, "این نام کاربری قابل ثبت‌نام نیست.")
        with db_connect() as con:
            con.execute("BEGIN IMMEDIATE")
            if con.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone():
                con.rollback()
                raise ApiError(409, "این نام کاربری قبلاً ثبت شده است.")
            cur = con.execute("INSERT INTO users(username,full_name,password_hash,role,approval_status,created_at) VALUES(?,?,?,?,?,?)",
                              (username, full_name, password_hash(password), "user", "pending", iso_now()))
            con.commit()
        return self.send_json(202, {"ok": True, "pending_approval": True,
                                    "message": "درخواست حساب ثبت شد و پس از تأیید مدیر فعال می‌شود."})

    def login(self):
        data = self.read_json()
        username = data.get("username", "")
        password = data.get("password", "")
        if not isinstance(username, str) or not isinstance(password, str) or len(username) > 80 or len(password) > 200:
            raise ApiError(400, "نام کاربری یا رمز عبور معتبر نیست.")
        username = username.strip().lower()
        key = self.client_ip() + "|" + username
        now = time.time()
        with _login_lock:
            hits = [t for t in _login_attempts.get(key, []) if now - t < 600]
            _login_attempts[key] = hits
            if len(hits) >= 8:
                raise ApiError(429, "تعداد تلاش ناموفق زیاد است؛ ۱۰ دقیقه دیگر دوباره تلاش کنید.")
        with db_connect() as con:
            row = con.execute("SELECT id,username,full_name,password_hash,role,approval_status FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
        # Do a dummy KDF when the username doesn't exist, to reduce user enumeration timing differences.
        valid = password_matches(password, row["password_hash"]) if row else password_matches(password, password_hash("constant-dummy-password"))
        if not row or not valid:
            with _login_lock:
                _login_attempts.setdefault(key, []).append(now)
            raise ApiError(401, "نام کاربری یا رمز عبور اشتباه است.")
        with _login_lock:
            _login_attempts.pop(key, None)
        if row["role"] != "admin" and row["approval_status"] == "pending":
            raise ApiError(403, "حساب شما ثبت شده و در انتظار تأیید مدیر است. پس از تأیید می‌توانید وارد شوید.")
        if row["role"] != "admin" and row["approval_status"] != "approved":
            raise ApiError(403, "درخواست حساب شما تأیید نشده است. برای پیگیری با مدیر سامانه تماس بگیرید.")
        return self.create_session(row["id"], {"id": row["id"], "username": row["username"], "full_name": row["full_name"], "role": row["role"]})

    def get_pending_users(self):
        self.require_user(admin=True)
        with db_connect() as con:
            rows = con.execute("""
                SELECT id, username, full_name, created_at
                FROM users
                WHERE role='user' AND approval_status='pending'
                ORDER BY created_at ASC, id ASC
            """).fetchall()
        users = [{"id": r["id"], "username": r["username"],
                  "full_name": r["full_name"], "created_at": r["created_at"]} for r in rows]
        return self.send_json(200, {"users": users, "count": len(users)})

    def change_user_approval(self):
        self.require_user(admin=True)
        data = self.read_json()
        raw_id = data.get("user_id")
        action = data.get("action")
        if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id <= 0:
            raise ApiError(400, "شناسه حساب نامعتبر است.")
        if action not in ("approve", "reject"):
            raise ApiError(400, "عملیات تأیید یا رد حساب معتبر نیست.")
        with db_connect() as con:
            con.execute("BEGIN IMMEDIATE")
            target = con.execute("SELECT id, role, approval_status FROM users WHERE id=?", (raw_id,)).fetchone()
            if not target or target["role"] != "user" or target["approval_status"] != "pending":
                con.rollback()
                raise ApiError(404, "درخواست در انتظار تأیید پیدا نشد؛ احتمالاً قبلاً رسیدگی شده است.")
            if action == "approve":
                con.execute("UPDATE users SET approval_status='approved' WHERE id=?", (raw_id,))
            else:
                # Only pending accounts can be rejected; no reservations can exist yet.
                con.execute("DELETE FROM users WHERE id=? AND role='user' AND approval_status='pending'", (raw_id,))
            con.commit()
        return self.send_json(200, {"ok": True, "action": action})

    def create_session(self, user_id: int, user: dict):
        raw_token = secrets.token_hex(32)
        digest = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        expires = (utc_now() + timedelta(seconds=SESSION_SECONDS)).isoformat(timespec="seconds")
        with db_connect() as con:
            con.execute("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)",
                        (digest, user_id, expires, iso_now()))
        cookie = f"ham_session={raw_token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={SESSION_SECONDS}"
        return self.send_json(200, {"ok": True, "user": user}, {"Set-Cookie": cookie})

    def logout(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie.get("ham_session").value if cookie.get("ham_session") else ""
        except Exception:
            token = ""
        if token and re.fullmatch(r"[a-f0-9]{64}", token):
            digest = hashlib.sha256(token.encode("ascii")).hexdigest()
            with db_connect() as con:
                con.execute("DELETE FROM sessions WHERE token_hash=?", (digest,))
        expire = "ham_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"
        return self.send_json(200, {"ok": True}, {"Set-Cookie": expire})

    def get_bookings(self, query):
        start_day, end_day = self.range_from_query(query)
        user = self.current_user()
        with db_connect() as con:
            rows = con.execute("""
                SELECT b.id,b.user_id,b.day,b.name,b.title,b.phone,b.people_count,
                       b.start_minute,b.end_minute,b.created_at,u.username
                FROM bookings b JOIN users u ON u.id=b.user_id
                WHERE b.day>=? AND b.day<=?
                ORDER BY b.day,b.start_minute,b.id
            """, (start_day, end_day)).fetchall()
        result = []
        for r in rows:
            item = {"id": r["id"], "day": r["day"], "name": r["name"], "title": r["title"],
                    "people_count": r["people_count"], "start": r["start_minute"], "end": r["end_minute"],
                    "mine": bool(user and user["id"] == r["user_id"])}
            if user and (user["role"] == "admin" or user["id"] == r["user_id"]):
                item["phone"] = r["phone"]
                item["username"] = r["username"]
            result.append(item)
        self.send_json(200, {"bookings": result, "from": start_day, "to": end_day,
                             "user": ({"id": user["id"], "role": user["role"]} if user else None)})

    def range_from_query(self, query):
        start_day = query.get("from", [""])[0]
        end_day = query.get("to", [""])[0]
        if not valid_iso_day(start_day) or not valid_iso_day(end_day):
            raise ApiError(400, "بازه تاریخ معتبر نیست.")
        first, last = date.fromisoformat(start_day), date.fromisoformat(end_day)
        if last < first or (last - first).days > 31:
            raise ApiError(400, "بازه زمانی باید حداکثر ۳۲ روز باشد.")
        return start_day, end_day

    def create_booking(self):
        user = self.require_user()
        data = self.read_json()
        day = data.get("day")
        if not valid_iso_day(day):
            raise ApiError(400, "تاریخ رزرو معتبر نیست.")
        if date.fromisoformat(day) < date.today():
            # Date validation is also checked client-side in Iran time; protect the API as well.
            tehran_today = datetime.now(timezone(timedelta(hours=3, minutes=30))).date()
            if date.fromisoformat(day) < tehran_today:
                raise ApiError(400, "برای تاریخ گذشته نمی‌توان رزرو ثبت کرد.")
        name = clean_text(data.get("name", ""), "نام رزروکننده", 2, 70)
        title = clean_text(data.get("title", ""), "موضوع رزرو", 2, 120)
        phone = normalize_digits(data.get("phone", "")) if isinstance(data.get("phone", ""), str) else ""
        phone = re.sub(r"[\s()\-]", "", phone)
        if not re.fullmatch(r"\+?[0-9]{7,15}", phone):
            raise ApiError(400, "شماره موبایل معتبر وارد کنید.")
        people = data.get("people_count")
        if isinstance(people, bool) or not isinstance(people, int) or people < 1 or people > 50:
            raise ApiError(400, "تعداد افراد باید بین ۱ تا ۵۰ نفر باشد.")
        start, end = data.get("start"), data.get("end")
        if isinstance(start, bool) or not isinstance(start, int) or isinstance(end, bool) or not isinstance(end, int):
            raise ApiError(400, "ساعت شروع و پایان معتبر نیست.")
        if start < 0 or end > 1440 or start >= end or start % 15 or end % 15:
            raise ApiError(400, "بازه ساعت باید معتبر و مضربی از ۱۵ دقیقه باشد.")
        repeat_weekly = data.get("repeat_weekly", False)
        if not isinstance(repeat_weekly, bool):
            raise ApiError(400, "گزینه تکرار هفتگی نامعتبر است.")
        if repeat_weekly and user["role"] != "admin":
            raise ApiError(403, "فقط مدیر سامانه می‌تواند رزرو تکرارشونده ثبت کند.")

        repeat_weeks = data.get("repeat_weeks", 1)
        if isinstance(repeat_weeks, bool) or not isinstance(repeat_weeks, int):
            raise ApiError(400, "تعداد هفته‌های تکرار باید یک عدد صحیح باشد.")
        if repeat_weekly and not 1 <= repeat_weeks <= 52:
            raise ApiError(400, "تعداد هفته‌های تکرار باید بین ۱ تا ۵۲ باشد.")
        if not repeat_weekly:
            repeat_weeks = 1

        # The selected date counts as week one; each next occurrence is seven days later.
        occurrence_days = [date.fromisoformat(day) + timedelta(days=7 * i)
                           for i in range(repeat_weeks)]
        with db_connect() as con:
            con.execute("BEGIN IMMEDIATE")
            for occurrence_day in occurrence_days:
                occurrence_iso = occurrence_day.isoformat()
                clash = con.execute(
                    "SELECT id FROM bookings WHERE day=? AND start_minute < ? AND end_minute > ? LIMIT 1",
                    (occurrence_iso, end, start)).fetchone()
                if clash:
                    con.rollback()
                    raise ApiError(409, f"در تاریخ {occurrence_iso} این بازه زمانی قبلاً رزرو شده است؛ برای جلوگیری از ثبت ناقص، هیچ رزروی ایجاد نشد.")
            booking_ids = []
            for occurrence_day in occurrence_days:
                cur = con.execute("""INSERT INTO bookings(user_id,day,name,title,phone,people_count,start_minute,end_minute,created_at)
                                    VALUES(?,?,?,?,?,?,?,?,?)""",
                                  (user["id"], occurrence_day.isoformat(), name, title, phone, people, start, end, iso_now()))
                booking_ids.append(cur.lastrowid)
            con.commit()
        self.send_json(201, {"ok": True, "id": booking_ids[0], "count": len(booking_ids),
                             "repeat_weekly": repeat_weekly, "weeks": len(booking_ids)})

    def export_csv(self, query):
        start_day, end_day = self.range_from_query(query)
        with db_connect() as con:
            rows = con.execute("""
                SELECT day,start_minute,end_minute,name,title,people_count
                FROM bookings WHERE day>=? AND day<=? ORDER BY day,start_minute,id
            """, (start_day, end_day)).fetchall()
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["تاریخ شمسی", "تاریخ میلادی", "روز هفته", "ساعت شروع", "ساعت پایان", "نام رزروکننده", "موضوع", "تعداد افراد"])
        weekdays = ["دوشنبه", "سه‌شنبه", "چهارشنبه", "پنجشنبه", "جمعه", "شنبه", "یکشنبه"]
        for r in rows:
            d = date.fromisoformat(r["day"])
            jy, jm, jd = gregorian_to_jalali(d.year, d.month, d.day)
            jalali_day = f"{jy:04d}/{jm:02d}/{jd:02d}"
            values = [jalali_day, r["day"], weekdays[d.weekday()], fmt_time(r["start_minute"]), fmt_time(r["end_minute"]),
                      csv_safe(r["name"]), csv_safe(r["title"]), r["people_count"]]
            writer.writerow(values)
        payload = output.getvalue().encode("utf-8-sig")
        filename = f"ham-otagh-week-{start_day}-to-{end_day}.csv"
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def serve_frontend(self):
        path = WEB_ROOT / "ham-otagh.html"
        try:
            payload = path.read_bytes()
        except OSError:
            return self.send_json(500, {"error": "فایل رابط کاربری روی سرور پیدا نشد."})
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; connect-src 'self'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(payload)


def gregorian_to_jalali(gy: int, gm: int, gd: int) -> tuple[int, int, int]:
    """Convert a Gregorian date to the Iranian Solar Hijri calendar."""
    month_days = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    if gy > 1600:
        jy = 979
        gy -= 1600
    else:
        jy = 0
        gy -= 621
    gy2 = gy + 1 if gm > 2 else gy
    days = (365 * gy) + ((gy2 + 3) // 4) - ((gy2 + 99) // 100) + ((gy2 + 399) // 400) - 80 + gd + month_days[gm - 1]
    jy += 33 * (days // 12053)
    days %= 12053
    jy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        jm = 1 + days // 31
        jd = 1 + days % 31
    else:
        jm = 7 + (days - 186) // 30
        jd = 1 + (days - 186) % 30
    return jy, jm, jd


def fmt_time(minutes: int) -> str:
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def csv_safe(value: str) -> str:
    value = str(value or "")
    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def main():
    init_db()
    class ReusableThreadingHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
    server = ReusableThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Ham-Otagh serving on {HOST}:{PORT}; database={DB_PATH}", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
