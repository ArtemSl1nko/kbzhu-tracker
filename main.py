import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import date as dt_date, datetime, timedelta
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from google import genai
from google.genai import types
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "nutrition.db"
STATIC_DIR = BASE_DIR / "static"

SESSION_COOKIE_NAME = "kbzhu_session"
SESSION_TTL_SECONDS = 30 * 24 * 60 * 60
DEFAULT_SECRET_KEY = secrets.token_hex(32)

SYSTEM_PROMPT = (
    "Ты точный спортивный нутрициолог. Проанализируй описание еды и/или фото блюда. "
    "Если точный вес не указан пользователем, оцени порцию реалистично по визуальным ориентирам "
    "или стандартным порциям. Обязательно учитывай способ приготовления (жарка на масле, варка, "
    "запекание, соусы). Верни СТРОГО валидный JSON без markdown-оберток формата: "
    '{"name": "Название блюда", "weight_g": 250, "calories": 420, "protein": 35.0, '
    '"fats": 14.5, "carbs": 38.0, "comment": "краткое пояснение оценки веса и КБЖУ"}.'
)


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


DEFAULT_WEEKDAY_WAKE_TIMES = json.dumps(
    {
        "0": "07:50",
        "1": "07:50",
        "2": "07:50",
        "3": "07:50",
        "4": "07:50",
        "5": "09:30",
        "6": "10:00",
    }
)


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}${dk.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, dk_hex = stored_hash.split("$", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _table_has_column(conn: sqlite3.Connection, table_name: str, column_name: str) -> bool:
    cols = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return any(col["name"] == column_name for col in cols)


def _init_user_defaults(conn: sqlite3.Connection, user_id: int) -> None:
    conn.execute(
        """
        INSERT OR IGNORE INTO settings (user_id, daily_calories, daily_protein, daily_fats, daily_carbs)
        VALUES (?, 2400, 180, 75, 250)
        """,
        (user_id,),
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO sleep_settings (user_id, target_hours, fall_asleep_min, weekday_wake_times)
        VALUES (?, 8.0, 15, ?)
        """,
        (user_id, DEFAULT_WEEKDAY_WAKE_TIMES),
    )


def _delete_user_and_data(conn: sqlite3.Connection, user_id: int) -> None:
    conn.execute("DELETE FROM meals WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM settings WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM workouts WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM workout_templates WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM daily_activity WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM sleep_settings WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM sleep_exceptions WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM sleep_logs WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


def _cleanup_old_guests(conn: sqlite3.Connection) -> None:
    cutoff = (datetime.utcnow() - timedelta(hours=1)).isoformat()
    old_guests = conn.execute(
        "SELECT id FROM users WHERE is_guest = 1 AND created_at < ?",
        (cutoff,),
    ).fetchall()
    for g in old_guests:
        _delete_user_and_data(conn, int(g["id"]))


def init_db() -> None:
    with get_db_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_guest INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )

        # Ensure admin user from .env exists and is up to date
        admin_user = os.getenv("AUTH_USERNAME", "admin").strip() or "admin"
        admin_pass = os.getenv("AUTH_PASSWORD", "changeme")
        admin_hash = _hash_password(admin_pass)
        now_iso = datetime.utcnow().isoformat()

        existing_admin = conn.execute("SELECT id, username FROM users WHERE id = 1").fetchone()
        if existing_admin is None:
            by_name = conn.execute("SELECT id FROM users WHERE username = ?", (admin_user,)).fetchone()
            if by_name is None:
                conn.execute(
                    "INSERT INTO users (id, username, password_hash, is_guest, created_at) VALUES (1, ?, ?, 0, ?)",
                    (admin_user, admin_hash, now_iso),
                )
                admin_id = 1
            else:
                admin_id = int(by_name["id"])
                conn.execute("UPDATE users SET password_hash = ?, is_guest = 0 WHERE id = ?", (admin_hash, admin_id))
        else:
            admin_id = 1
            conn.execute(
                "UPDATE users SET username = ?, password_hash = ?, is_guest = 0 WHERE id = 1",
                (admin_user, admin_hash),
            )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS meals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL DEFAULT 1,
                date TEXT NOT NULL,
                time TEXT NOT NULL,
                name TEXT NOT NULL,
                weight_g INTEGER NOT NULL,
                calories INTEGER NOT NULL,
                protein REAL NOT NULL,
                fats REAL NOT NULL,
                carbs REAL NOT NULL
            )
            """
        )
        if not _table_has_column(conn, "meals", "user_id"):
            conn.execute("ALTER TABLE meals ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1")
            conn.execute("UPDATE meals SET user_id = ? WHERE user_id IS NULL", (admin_id,))
        conn.execute("CREATE INDEX IF NOT EXISTS idx_meals_user_date ON meals (user_id, date)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL,
                daily_calories INTEGER NOT NULL DEFAULT 2400,
                daily_protein REAL NOT NULL DEFAULT 180,
                daily_fats REAL NOT NULL DEFAULT 75,
                daily_carbs REAL NOT NULL DEFAULT 250
            )
            """
        )
        if not _table_has_column(conn, "settings", "user_id"):
            conn.execute("ALTER TABLE settings RENAME TO settings_old")
            conn.execute(
                """
                CREATE TABLE settings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER UNIQUE NOT NULL,
                    daily_calories INTEGER NOT NULL DEFAULT 2400,
                    daily_protein REAL NOT NULL DEFAULT 180,
                    daily_fats REAL NOT NULL DEFAULT 75,
                    daily_carbs REAL NOT NULL DEFAULT 250
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO settings (user_id, daily_calories, daily_protein, daily_fats, daily_carbs)
                SELECT ?, daily_calories, daily_protein, daily_fats, daily_carbs FROM settings_old
                """,
                (admin_id,),
            )
            conn.execute("DROP TABLE settings_old")

        # Gym & Activity tables
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS workout_templates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL DEFAULT 1,
                name TEXT NOT NULL,
                sort_order INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        if not _table_has_column(conn, "workout_templates", "user_id"):
            conn.execute("ALTER TABLE workout_templates ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS template_exercises (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                template_id INTEGER NOT NULL,
                exercise_name TEXT NOT NULL,
                target_sets INTEGER NOT NULL DEFAULT 3,
                target_rep_min INTEGER NOT NULL DEFAULT 8,
                target_rep_max INTEGER NOT NULL DEFAULT 12,
                sets_plan TEXT NOT NULL DEFAULT '',
                sort_order INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (template_id) REFERENCES workout_templates(id) ON DELETE CASCADE
            )
            """
        )
        if not _table_has_column(conn, "template_exercises", "sets_plan"):
            conn.execute("ALTER TABLE template_exercises ADD COLUMN sets_plan TEXT NOT NULL DEFAULT ''")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS workouts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL DEFAULT 1,
                date TEXT NOT NULL,
                template_id INTEGER,
                template_name TEXT NOT NULL,
                duration_min INTEGER NOT NULL DEFAULT 0,
                estimated_kcal INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                ai_review TEXT NOT NULL DEFAULT ''
            )
            """
        )
        if not _table_has_column(conn, "workouts", "user_id"):
            conn.execute("ALTER TABLE workouts ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_workouts_user_date ON workouts (user_id, date)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS workout_sets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                workout_id INTEGER NOT NULL,
                exercise_name TEXT NOT NULL,
                set_number INTEGER NOT NULL,
                weight_kg REAL NOT NULL DEFAULT 0,
                reps INTEGER NOT NULL DEFAULT 0,
                set_type TEXT NOT NULL DEFAULT 'work',
                FOREIGN KEY (workout_id) REFERENCES workouts(id) ON DELETE CASCADE
            )
            """
        )
        if not _table_has_column(conn, "workout_sets", "set_type"):
            conn.execute("ALTER TABLE workout_sets ADD COLUMN set_type TEXT NOT NULL DEFAULT 'work'")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_workout_sets_workout ON workout_sets (workout_id)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS daily_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                date TEXT NOT NULL,
                steps INTEGER NOT NULL DEFAULT 0,
                distance_km REAL NOT NULL DEFAULT 0,
                steps_kcal INTEGER NOT NULL DEFAULT 0,
                source_note TEXT NOT NULL DEFAULT '',
                UNIQUE(user_id, date)
            )
            """
        )
        if not _table_has_column(conn, "daily_activity", "user_id"):
            conn.execute("ALTER TABLE daily_activity RENAME TO daily_activity_old")
            conn.execute(
                """
                CREATE TABLE daily_activity (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    date TEXT NOT NULL,
                    steps INTEGER NOT NULL DEFAULT 0,
                    distance_km REAL NOT NULL DEFAULT 0,
                    steps_kcal INTEGER NOT NULL DEFAULT 0,
                    source_note TEXT NOT NULL DEFAULT '',
                    UNIQUE(user_id, date)
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO daily_activity (user_id, date, steps, distance_km, steps_kcal, source_note)
                SELECT ?, date, steps, distance_km, steps_kcal, source_note FROM daily_activity_old
                """,
                (admin_id,),
            )
            conn.execute("DROP TABLE daily_activity_old")

        # Sleep tables
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sleep_settings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL,
                target_hours REAL NOT NULL DEFAULT 8.0,
                fall_asleep_min INTEGER NOT NULL DEFAULT 15,
                weekday_wake_times TEXT NOT NULL
            )
            """
        )
        if not _table_has_column(conn, "sleep_settings", "user_id"):
            conn.execute("ALTER TABLE sleep_settings RENAME TO sleep_settings_old")
            conn.execute(
                """
                CREATE TABLE sleep_settings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER UNIQUE NOT NULL,
                    target_hours REAL NOT NULL DEFAULT 8.0,
                    fall_asleep_min INTEGER NOT NULL DEFAULT 15,
                    weekday_wake_times TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO sleep_settings (user_id, target_hours, fall_asleep_min, weekday_wake_times)
                SELECT ?, target_hours, fall_asleep_min, weekday_wake_times FROM sleep_settings_old
                """,
                (admin_id,),
            )
            conn.execute("DROP TABLE sleep_settings_old")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sleep_exceptions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                date TEXT NOT NULL,
                wake_time TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                UNIQUE(user_id, date)
            )
            """
        )
        if not _table_has_column(conn, "sleep_exceptions", "user_id"):
            conn.execute("ALTER TABLE sleep_exceptions RENAME TO sleep_exceptions_old")
            conn.execute(
                """
                CREATE TABLE sleep_exceptions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    date TEXT NOT NULL,
                    wake_time TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    UNIQUE(user_id, date)
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO sleep_exceptions (user_id, date, wake_time, note)
                SELECT ?, date, wake_time, note FROM sleep_exceptions_old
                """,
                (admin_id,),
            )
            conn.execute("DROP TABLE sleep_exceptions_old")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sleep_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                date TEXT NOT NULL,
                bed_time TEXT NOT NULL DEFAULT '',
                wake_time TEXT NOT NULL DEFAULT '',
                actual_hours REAL NOT NULL DEFAULT 0,
                nap_minutes INTEGER NOT NULL DEFAULT 0,
                quality_note TEXT NOT NULL DEFAULT '',
                UNIQUE(user_id, date)
            )
            """
        )
        if not _table_has_column(conn, "sleep_logs", "user_id"):
            conn.execute("ALTER TABLE sleep_logs RENAME TO sleep_logs_old")
            conn.execute(
                """
                CREATE TABLE sleep_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    date TEXT NOT NULL,
                    bed_time TEXT NOT NULL DEFAULT '',
                    wake_time TEXT NOT NULL DEFAULT '',
                    actual_hours REAL NOT NULL DEFAULT 0,
                    nap_minutes INTEGER NOT NULL DEFAULT 0,
                    quality_note TEXT NOT NULL DEFAULT '',
                    UNIQUE(user_id, date)
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO sleep_logs (user_id, date, bed_time, wake_time, actual_hours, nap_minutes, quality_note)
                SELECT ?, date, bed_time, wake_time, actual_hours, nap_minutes, quality_note FROM sleep_logs_old
                """,
                (admin_id,),
            )
            conn.execute("DROP TABLE sleep_logs_old")

        _init_user_defaults(conn, admin_id)

        # Seed starter workout templates once for admin if empty
        tmpl_count = conn.execute(
            "SELECT COUNT(*) FROM workout_templates WHERE user_id = ?",
            (admin_id,),
        ).fetchone()[0]
        if tmpl_count == 0:
            starter_templates = [
                (
                    "Грудь / Трицепс",
                    1,
                    [
                        ("Жим штанги лежа", 4, 6, 10),
                        ("Жим гантелей на наклонной", 3, 8, 12),
                        ("Разводка гантелей", 3, 12, 15),
                        ("Французский жим / блок на трицепс", 3, 10, 14),
                    ],
                ),
                (
                    "Спина / Бицепс",
                    2,
                    [
                        ("Подтягивания / тяга верхнего блока", 4, 8, 12),
                        ("Тяга штанги в наклоне", 4, 8, 12),
                        ("Горизонтальная тяга блока", 3, 10, 12),
                        ("Подъем гантелей на бицепс", 3, 10, 14),
                    ],
                ),
                (
                    "Ноги / Плечи",
                    3,
                    [
                        ("Приседания со штангой / жим ногами", 4, 8, 12),
                        ("Румынская тяга", 3, 8, 12),
                        ("Жим гантелей сидя", 4, 8, 12),
                        ("Махи гантелями в стороны", 3, 12, 15),
                    ],
                ),
            ]
            for tmpl_name, sort_ord, exercises in starter_templates:
                cur = conn.execute(
                    "INSERT INTO workout_templates (user_id, name, sort_order) VALUES (?, ?, ?)",
                    (admin_id, tmpl_name, sort_ord),
                )
                tid = cur.lastrowid
                for idx, (ex_name, sets_cnt, rmin, rmax) in enumerate(exercises, start=1):
                    conn.execute(
                        """
                        INSERT INTO template_exercises
                        (template_id, exercise_name, target_sets, target_rep_min, target_rep_max, sort_order)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (tid, ex_name, sets_cnt, rmin, rmax, idx),
                    )

        conn.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    yield


app = FastAPI(title="КБЖУ Дневник", lifespan=lifespan)

_raw_domain = os.getenv("DOMAIN", "").strip()
_domain_host = _raw_domain.split("://")[-1].split("/")[0].split(":")[0].strip() if _raw_domain else ""

if _domain_host:
    _allowed_hosts = [_domain_host, "localhost", "127.0.0.1", "testserver"]
    _cors_origins = [
        f"https://{_domain_host}",
        f"http://{_domain_host}",
        "http://localhost",
        "http://localhost:8000",
        "http://127.0.0.1",
        "http://127.0.0.1:8000",
    ]
else:
    _allowed_hosts = ["*"]
    _cors_origins = ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_allowed_hosts)
app.add_middleware(ProxyHeadersMiddleware, trusted_hosts="*")


class LoginPayload(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


def _get_secret_key() -> bytes:
    secret = os.getenv("SECRET_KEY", "").strip() or DEFAULT_SECRET_KEY
    return secret.encode("utf-8")


def _get_auth_credentials() -> tuple[str, str]:
    username = os.getenv("AUTH_USERNAME", "admin")
    password = os.getenv("AUTH_PASSWORD", "changeme")
    return username, password


def _is_secure_request(request: Request) -> bool:
    https_only = os.getenv("HTTPS_ONLY", "false").strip().lower() in ("1", "true", "yes")
    if https_only:
        return True
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if forwarded_proto == "https":
        return True
    return request.url.scheme == "https"


def _create_session_token(user_id: int, username: str, is_guest: bool, ttl_seconds: int = SESSION_TTL_SECONDS) -> str:
    payload = {"uid": user_id, "u": username, "g": int(is_guest), "exp": int(time.time()) + ttl_seconds}
    payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
    sig = hmac.new(_get_secret_key(), payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{payload_b64}.{sig_b64}"


def _verify_session_token(token: Optional[str]) -> Optional[dict]:
    if not token or "." not in token:
        return None
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(_get_secret_key(), payload_b64.encode("ascii"), hashlib.sha256).digest()
        expected_sig_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
        if not hmac.compare_digest(sig_b64, expected_sig_b64):
            return None

        padding = "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp", 0)) <= int(time.time()):
            return None

        uid = int(payload.get("uid", 0))
        if uid <= 0:
            return None
        with get_db_connection() as conn:
            row = conn.execute(
                "SELECT id, username, is_guest FROM users WHERE id = ?",
                (uid,),
            ).fetchone()
        if row is None:
            return None
        return {
            "id": int(row["id"]),
            "username": str(row["username"]),
            "is_guest": bool(row["is_guest"]),
        }
    except Exception:
        return None


def require_auth(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    user = _verify_session_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Требуется авторизация")
    return user


class MealPayload(BaseModel):
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    time: str = Field(..., pattern=r"^\d{2}:\d{2}$")
    name: str = Field(..., min_length=1, max_length=200)
    weight_g: int = Field(..., ge=0)
    calories: int = Field(..., ge=0)
    protein: float = Field(..., ge=0)
    fats: float = Field(..., ge=0)
    carbs: float = Field(..., ge=0)


class SettingsPayload(BaseModel):
    daily_calories: int = Field(..., ge=100, le=20000)
    daily_protein: float = Field(..., ge=0, le=2000)
    daily_fats: float = Field(..., ge=0, le=2000)
    daily_carbs: float = Field(..., ge=0, le=2000)


class AnalyzeResponse(BaseModel):
    name: str
    weight_g: int
    calories: int
    protein: float
    fats: float
    carbs: float
    comment: str


def _row_to_meal_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "date": row["date"],
        "time": row["time"],
        "name": row["name"],
        "weight_g": int(row["weight_g"]),
        "calories": int(row["calories"]),
        "protein": round(float(row["protein"]), 1),
        "fats": round(float(row["fats"]), 1),
        "carbs": round(float(row["carbs"]), 1),
    }


def _get_settings_dict(conn: sqlite3.Connection, user_id: int) -> dict:
    row = conn.execute(
        "SELECT daily_calories, daily_protein, daily_fats, daily_carbs FROM settings WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    if row is None:
        return {
            "daily_calories": 2400,
            "daily_protein": 180.0,
            "daily_fats": 75.0,
            "daily_carbs": 250.0,
        }
    return {
        "daily_calories": int(row["daily_calories"]),
        "daily_protein": round(float(row["daily_protein"]), 1),
        "daily_fats": round(float(row["daily_fats"]), 1),
        "daily_carbs": round(float(row["daily_carbs"]), 1),
    }


def _extract_json_object(raw_text: str) -> dict:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        match = re.search(r"\{[\s\S]*\}", cleaned)
        if not match:
            raise
        data = json.loads(match.group(0))
    if not isinstance(data, dict):
        raise ValueError("Ответ модели не является JSON-объектом.")
    return data


def _to_non_negative_int(value: object, field_name: str) -> int:
    try:
        num = int(round(float(value)))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Поле '{field_name}' должно быть числом.") from exc
    return max(0, num)


def _to_non_negative_float(value: object, field_name: str) -> float:
    try:
        num = round(float(value), 1)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Поле '{field_name}' должно быть числом.") from exc
    return max(0.0, num)


@app.post("/api/login")
def login(payload: LoginPayload, request: Request, response: Response):
    clean_user = payload.username.strip()
    if not clean_user or not payload.password:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")

    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, is_guest FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()
        if row is None or not _verify_password(payload.password, row["password_hash"]):
            raise HTTPException(status_code=401, detail="Неверный логин или пароль")
        user_id = int(row["id"])
        username = str(row["username"])
        is_guest = bool(row["is_guest"])

    token = _create_session_token(user_id, username, is_guest)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_is_secure_request(request),
        path="/",
    )
    return {"ok": True, "username": "Гость" if is_guest else username, "is_guest": is_guest}


@app.post("/api/register")
def register(payload: LoginPayload, request: Request, response: Response):
    clean_user = payload.username.strip()
    if not clean_user or not payload.password:
        raise HTTPException(status_code=400, detail="Укажите логин и пароль")

    pw_hash = _hash_password(payload.password)
    now_iso = datetime.utcnow().isoformat()
    with get_db_connection() as conn:
        exists = conn.execute("SELECT id FROM users WHERE username = ?", (clean_user,)).fetchone()
        if exists is not None:
            raise HTTPException(status_code=400, detail="Этот логин уже занят")
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, is_guest, created_at) VALUES (?, ?, 0, ?)",
            (clean_user, pw_hash, now_iso),
        )
        user_id = int(cur.lastrowid)
        _init_user_defaults(conn, user_id)
        conn.commit()

    token = _create_session_token(user_id, clean_user, False)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_is_secure_request(request),
        path="/",
    )
    return {"ok": True, "username": clean_user}


@app.post("/api/guest")
def guest_login(request: Request, response: Response):
    guest_name = f"guest_{secrets.token_hex(3)}"
    guest_hash = _hash_password(secrets.token_hex(16))
    now_iso = datetime.utcnow().isoformat()

    with get_db_connection() as conn:
        _cleanup_old_guests(conn)
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, is_guest, created_at) VALUES (?, ?, 1, ?)",
            (guest_name, guest_hash, now_iso),
        )
        user_id = int(cur.lastrowid)
        _init_user_defaults(conn, user_id)
        conn.commit()

    token = _create_session_token(user_id, guest_name, True, ttl_seconds=24 * 3600)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=_is_secure_request(request),
        path="/",
    )
    return {"ok": True, "username": "Гость", "is_guest": True}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    user = _verify_session_token(token)
    if user and user.get("is_guest"):
        with get_db_connection() as conn:
            _delete_user_and_data(conn, int(user["id"]))
            conn.commit()

    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_is_secure_request(request),
    )
    return {"ok": True}


@app.get("/api/me")
def get_me(current_user: dict = Depends(require_auth)):
    return {
        "authenticated": True,
        "username": "Гость" if current_user["is_guest"] else current_user["username"],
        "is_guest": current_user["is_guest"],
    }


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze_meal(
    text: str = Form(default=""),
    image: Optional[UploadFile] = File(default=None),
    current_user: dict = Depends(require_auth),
):
    clean_text = text.strip()
    image_bytes = b""
    mime_type = "image/jpeg"

    if image is not None and image.filename:
        image_bytes = await image.read()
        if image.content_type and image.content_type.startswith("image/"):
            mime_type = image.content_type

    if not clean_text and not image_bytes:
        raise HTTPException(
            status_code=400,
            detail="Укажите описание блюда или прикрепите фотографию.",
        )

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise HTTPException(
            status_code=500,
            detail="Не задан GEMINI_API_KEY в переменных окружения или файле .env.",
        )

    contents: list = []
    if clean_text:
        contents.append(f"Описание от пользователя: {clean_text}")
    else:
        contents.append("Определи блюдо и его КБЖУ по фотографии.")

    if image_bytes:
        contents.append(types.Part.from_bytes(data=image_bytes, mime_type=mime_type))

    model_name = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"

    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model_name,
            contents=contents,
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_PROMPT,
                response_mime_type="application/json",
                temperature=0.2,
            ),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Ошибка обращения к Gemini API: {exc}",
        ) from exc

    raw_output = (response.text or "").strip()
    if not raw_output:
        raise HTTPException(
            status_code=502,
            detail="Gemini API вернул пустой ответ.",
        )

    try:
        parsed = _extract_json_object(raw_output)
        name = str(parsed.get("name") or "").strip()
        if not name:
            raise ValueError("Поле 'name' отсутствует или пустое.")

        result = AnalyzeResponse(
            name=name[:200],
            weight_g=_to_non_negative_int(parsed.get("weight_g"), "weight_g"),
            calories=_to_non_negative_int(parsed.get("calories"), "calories"),
            protein=_to_non_negative_float(parsed.get("protein"), "protein"),
            fats=_to_non_negative_float(parsed.get("fats"), "fats"),
            carbs=_to_non_negative_float(parsed.get("carbs"), "carbs"),
            comment=str(parsed.get("comment") or "").strip(),
        )
        return result
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Не удалось разобрать JSON-ответ модели: {exc}",
        ) from exc


@app.get("/api/meals")
def get_meals(
    date: Optional[str] = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    current_user: dict = Depends(require_auth),
):
    target_date = date or dt_date.today().isoformat()
    uid = current_user["id"]
    with get_db_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, date, time, name, weight_g, calories, protein, fats, carbs
            FROM meals
            WHERE user_id = ? AND date = ?
            ORDER BY time ASC, id ASC
            """,
            (uid, target_date),
        ).fetchall()
        meals = [_row_to_meal_dict(r) for r in rows]
        totals = {
            "calories": sum(m["calories"] for m in meals),
            "protein": round(sum(m["protein"] for m in meals), 1),
            "fats": round(sum(m["fats"] for m in meals), 1),
            "carbs": round(sum(m["carbs"] for m in meals), 1),
        }
        settings = _get_settings_dict(conn, uid)
    return {
        "date": target_date,
        "meals": meals,
        "totals": totals,
        "settings": settings,
    }


@app.post("/api/meals", status_code=201)
def create_meal(payload: MealPayload, current_user: dict = Depends(require_auth)):
    clean_name = payload.name.strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Название блюда не может быть пустым.")
    uid = current_user["id"]

    with get_db_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO meals (user_id, date, time, name, weight_g, calories, protein, fats, carbs)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uid,
                payload.date,
                payload.time,
                clean_name,
                payload.weight_g,
                payload.calories,
                round(payload.protein, 1),
                round(payload.fats, 1),
                round(payload.carbs, 1),
            ),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id, date, time, name, weight_g, calories, protein, fats, carbs FROM meals WHERE id = ? AND user_id = ?",
            (cursor.lastrowid, uid),
        ).fetchone()
    return _row_to_meal_dict(row)


@app.put("/api/meals/{meal_id}")
def update_meal(meal_id: int, payload: MealPayload, current_user: dict = Depends(require_auth)):
    clean_name = payload.name.strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Название блюда не может быть пустым.")
    uid = current_user["id"]

    with get_db_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE meals
            SET date = ?, time = ?, name = ?, weight_g = ?, calories = ?, protein = ?, fats = ?, carbs = ?
            WHERE id = ? AND user_id = ?
            """,
            (
                payload.date,
                payload.time,
                clean_name,
                payload.weight_g,
                payload.calories,
                round(payload.protein, 1),
                round(payload.fats, 1),
                round(payload.carbs, 1),
                meal_id,
                uid,
            ),
        )
        conn.commit()
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Запись не найдена.")
        row = conn.execute(
            "SELECT id, date, time, name, weight_g, calories, protein, fats, carbs FROM meals WHERE id = ? AND user_id = ?",
            (meal_id, uid),
        ).fetchone()
    return _row_to_meal_dict(row)


@app.delete("/api/meals/{meal_id}")
def delete_meal(meal_id: int, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        cursor = conn.execute("DELETE FROM meals WHERE id = ? AND user_id = ?", (meal_id, uid))
        conn.commit()
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Запись не найдена.")
    return {"status": "deleted", "id": meal_id}


@app.get("/api/settings")
def get_settings(current_user: dict = Depends(require_auth)):
    with get_db_connection() as conn:
        return _get_settings_dict(conn, current_user["id"])


@app.post("/api/settings")
def update_settings(payload: SettingsPayload, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO settings (user_id, daily_calories, daily_protein, daily_fats, daily_carbs)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                daily_calories = excluded.daily_calories,
                daily_protein = excluded.daily_protein,
                daily_fats = excluded.daily_fats,
                daily_carbs = excluded.daily_carbs
            """,
            (
                uid,
                payload.daily_calories,
                round(payload.daily_protein, 1),
                round(payload.daily_fats, 1),
                round(payload.daily_carbs, 1),
            ),
        )
        conn.commit()
        return _get_settings_dict(conn, uid)


# ==================== GYM & ACTIVITY ====================

ACTIVITY_SCREENSHOT_PROMPT = (
    "Ты парсер фитнес-статистики. Изучи скриншот (например, Samsung Health). "
    "Извлеки количество шагов (steps), пройденную дистанцию в км (distance_km) и "
    "сожженные калории за активность/шаги (active_kcal). Если на скриншоте указаны "
    "только шаги без калорий, рассчитай active_kcal примерно как steps * 0.045. "
    'Верни строго JSON: {"steps": int, "distance_km": float, "active_kcal": int, "note": "краткое пояснение"}.'
)

WORKOUT_REVIEW_PROMPT = (
    "Ты спортивный тренер и физиолог. Проанализируй текущую силовую тренировку и историю "
    "предыдущих тренировок по этому же шаблону. Обязательно учитывай разделение подходов на "
    "разминочные (set_type='warmup') и рабочие (set_type='work'). Прогрессию весов и прогноз "
    "на следующую тренировку строй, опираясь именно на рабочие подходы (разминочные учитывай "
    "только в общем объеме/калориях). Оцени примерный расход калорий (estimated_kcal) "
    "с учетом общего тоннажа, количества подходов и длительности (чисто для статистики). "
    "Дай краткий разбор прогресса (summary: где вырос тоннаж/рабочие веса, где просел). "
    "Сформируй план на следующую такую же тренировку (next_workout_plan) по принципу двойной прогрессии: "
    "для каждого упражнения укажи рекомендуемый целевой вес и повторения для рабочих подходов. "
    "Верни СТРОГО валидный JSON без markdown формата: "
    '{"estimated_kcal": 320, "summary": "краткий разбор", '
    '"next_workout_plan": [{"exercise_name": "Жим штанги лежа", "target_weight_kg": 82.5, "target_reps": "8-10", "note": "пояснение"}]}.'
)


def _call_gemini_json(contents: list, system_instruction: str, temperature: float = 0.2) -> dict:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise HTTPException(
            status_code=500,
            detail="Не задан GEMINI_API_KEY в переменных окружения или файле .env.",
        )
    model_name = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"
    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model_name,
            contents=contents,
            config=types.GenerateContentConfig(
                system_instruction=system_instruction,
                response_mime_type="application/json",
                temperature=temperature,
            ),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Ошибка обращения к Gemini API: {exc}",
        ) from exc

    raw_output = (response.text or "").strip()
    if not raw_output:
        raise HTTPException(status_code=502, detail="Gemini API вернул пустой ответ.")
    try:
        return _extract_json_object(raw_output)
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Не удалось разобрать JSON-ответ модели: {exc}",
        ) from exc


class ActivityPayload(BaseModel):
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    steps: int = Field(..., ge=0, le=500000)
    distance_km: float = Field(default=0.0, ge=0, le=500)
    steps_kcal: int = Field(default=0, ge=0, le=50000)
    source_note: str = Field(default="", max_length=300)


class TemplateSetStepPayload(BaseModel):
    sets_count: int = Field(default=1, ge=1, le=20)
    rep_min: int = Field(default=8, ge=1, le=100)
    rep_max: int = Field(default=12, ge=1, le=100)
    set_type: str = Field(default="work", pattern=r"^(warmup|work)$")


class TemplateExercisePayload(BaseModel):
    exercise_name: str = Field(..., min_length=1, max_length=150)
    target_sets: int = Field(default=3, ge=1, le=20)
    target_rep_min: int = Field(default=8, ge=1, le=100)
    target_rep_max: int = Field(default=12, ge=1, le=100)
    sets_plan: list[TemplateSetStepPayload] = Field(default_factory=list)


class TemplatePayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    exercises: list[TemplateExercisePayload] = Field(default_factory=list)


class WorkoutSetPayload(BaseModel):
    exercise_name: str = Field(..., min_length=1, max_length=150)
    set_number: int = Field(..., ge=1, le=50)
    weight_kg: float = Field(..., ge=0, le=1000)
    reps: int = Field(..., ge=0, le=500)
    set_type: str = Field(default="work", pattern=r"^(warmup|work)$")


class WorkoutFinishPayload(BaseModel):
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    template_id: Optional[int] = None
    template_name: str = Field(..., min_length=1, max_length=120)
    duration_min: int = Field(default=45, ge=1, le=600)
    notes: str = Field(default="", max_length=500)
    sets: list[WorkoutSetPayload] = Field(default_factory=list)


@app.get("/api/activity")
def get_activity(
    date: Optional[str] = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    current_user: dict = Depends(require_auth),
):
    target_date = date or dt_date.today().isoformat()
    uid = current_user["id"]
    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT date, steps, distance_km, steps_kcal, source_note FROM daily_activity WHERE user_id = ? AND date = ?",
            (uid, target_date),
        ).fetchone()
        workout_row = conn.execute(
            "SELECT COALESCE(SUM(estimated_kcal), 0) AS wk_kcal FROM workouts WHERE user_id = ? AND date = ?",
            (uid, target_date),
        ).fetchone()

    steps = int(row["steps"]) if row else 0
    distance_km = round(float(row["distance_km"]), 2) if row else 0.0
    steps_kcal = int(row["steps_kcal"]) if row else 0
    source_note = str(row["source_note"]) if row else ""
    workout_kcal = int(workout_row["wk_kcal"]) if workout_row else 0

    return {
        "date": target_date,
        "steps": steps,
        "steps_goal": 10000,
        "distance_km": distance_km,
        "steps_kcal": steps_kcal,
        "workout_kcal": workout_kcal,
        "total_active_kcal": steps_kcal + workout_kcal,
        "source_note": source_note,
    }


@app.post("/api/activity/analyze-screenshot")
async def analyze_activity_screenshot(
    image: UploadFile = File(...),
    current_user: dict = Depends(require_auth),
):
    image_bytes = await image.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Прикрепите скриншот активности.")
    mime_type = image.content_type if (image.content_type and image.content_type.startswith("image/")) else "image/jpeg"
    contents = [
        "Извлеки шаги, дистанцию и активные калории со скриншота.",
        types.Part.from_bytes(data=image_bytes, mime_type=mime_type),
    ]
    parsed = _call_gemini_json(contents, ACTIVITY_SCREENSHOT_PROMPT, temperature=0.1)
    steps = _to_non_negative_int(parsed.get("steps", 0), "steps")
    distance_km = round(max(0.0, float(parsed.get("distance_km") or 0.0)), 2)
    raw_kcal = parsed.get("active_kcal")
    active_kcal = _to_non_negative_int(raw_kcal if raw_kcal is not None else round(steps * 0.045), "active_kcal")
    note = str(parsed.get("note") or "").strip()
    return {
        "steps": steps,
        "distance_km": distance_km,
        "active_kcal": active_kcal,
        "note": note,
    }


@app.post("/api/activity")
def save_activity(payload: ActivityPayload, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO daily_activity (user_id, date, steps, distance_km, steps_kcal, source_note)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id, date) DO UPDATE SET
                steps = excluded.steps,
                distance_km = excluded.distance_km,
                steps_kcal = excluded.steps_kcal,
                source_note = excluded.source_note
            """,
            (
                uid,
                payload.date,
                payload.steps,
                round(payload.distance_km, 2),
                payload.steps_kcal,
                payload.source_note.strip(),
            ),
        )
        conn.commit()
    return get_activity(date=payload.date, current_user=current_user)


def _normalize_exercise_plan(ex: TemplateExercisePayload) -> tuple[int, int, int, str]:
    if ex.sets_plan:
        cleaned_steps = []
        for step in ex.sets_plan:
            rmin = step.rep_min
            rmax = max(rmin, step.rep_max)
            cleaned_steps.append(
                {
                    "sets_count": step.sets_count,
                    "rep_min": rmin,
                    "rep_max": rmax,
                    "set_type": step.set_type,
                }
            )
        total_sets = sum(s["sets_count"] for s in cleaned_steps)
        work_steps = [s for s in cleaned_steps if s["set_type"] == "work"] or cleaned_steps
        return total_sets, work_steps[0]["rep_min"], work_steps[0]["rep_max"], json.dumps(cleaned_steps, ensure_ascii=False)

    rmin = ex.target_rep_min
    rmax = max(rmin, ex.target_rep_max)
    fallback_plan = [{"sets_count": ex.target_sets, "rep_min": rmin, "rep_max": rmax, "set_type": "work"}]
    return ex.target_sets, rmin, rmax, json.dumps(fallback_plan, ensure_ascii=False)


def _parse_sets_plan(ex_row: sqlite3.Row) -> list[dict]:
    raw_plan = str(ex_row["sets_plan"] or "").strip() if "sets_plan" in ex_row.keys() else ""
    if raw_plan:
        try:
            parsed = json.loads(raw_plan)
            if isinstance(parsed, list) and parsed:
                return [
                    {
                        "sets_count": max(1, int(s.get("sets_count", 1))),
                        "rep_min": max(1, int(s.get("rep_min", 8))),
                        "rep_max": max(1, int(s.get("rep_max", 12))),
                        "set_type": "warmup" if s.get("set_type") == "warmup" else "work",
                    }
                    for s in parsed
                    if isinstance(s, dict)
                ]
        except Exception:
            pass
    return [
        {
            "sets_count": int(ex_row["target_sets"]),
            "rep_min": int(ex_row["target_rep_min"]),
            "rep_max": int(ex_row["target_rep_max"]),
            "set_type": "work",
        }
    ]


def _fetch_template_with_exercises(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
    ex_rows = conn.execute(
        """
        SELECT id, exercise_name, target_sets, target_rep_min, target_rep_max, sets_plan, sort_order
        FROM template_exercises
        WHERE template_id = ?
        ORDER BY sort_order ASC, id ASC
        """,
        (row["id"],),
    ).fetchall()
    return {
        "id": row["id"],
        "name": row["name"],
        "sort_order": row["sort_order"],
        "exercises": [
            {
                "id": ex["id"],
                "exercise_name": ex["exercise_name"],
                "target_sets": ex["target_sets"],
                "target_rep_min": ex["target_rep_min"],
                "target_rep_max": ex["target_rep_max"],
                "sets_plan": _parse_sets_plan(ex),
                "sort_order": ex["sort_order"],
            }
            for ex in ex_rows
        ],
    }


@app.get("/api/templates")
def get_templates(current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        rows = conn.execute(
            "SELECT id, name, sort_order FROM workout_templates WHERE user_id = ? ORDER BY sort_order ASC, id ASC",
            (uid,),
        ).fetchall()
        return {"templates": [_fetch_template_with_exercises(conn, r) for r in rows]}


@app.post("/api/templates", status_code=201)
def create_template(payload: TemplatePayload, current_user: dict = Depends(require_auth)):
    clean_name = payload.name.strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Название шаблона не может быть пустым.")
    uid = current_user["id"]
    with get_db_connection() as conn:
        max_sort = conn.execute(
            "SELECT COALESCE(MAX(sort_order), 0) FROM workout_templates WHERE user_id = ?",
            (uid,),
        ).fetchone()[0]
        cur = conn.execute(
            "INSERT INTO workout_templates (user_id, name, sort_order) VALUES (?, ?, ?)",
            (uid, clean_name, int(max_sort) + 1),
        )
        tid = cur.lastrowid
        for idx, ex in enumerate(payload.exercises, start=1):
            ex_name = ex.exercise_name.strip()
            if not ex_name:
                continue
            t_sets, r_min, r_max, s_plan_json = _normalize_exercise_plan(ex)
            conn.execute(
                """
                INSERT INTO template_exercises
                (template_id, exercise_name, target_sets, target_rep_min, target_rep_max, sets_plan, sort_order)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (tid, ex_name, t_sets, r_min, r_max, s_plan_json, idx),
            )
        conn.commit()
        row = conn.execute("SELECT id, name, sort_order FROM workout_templates WHERE id = ? AND user_id = ?", (tid, uid)).fetchone()
        return _fetch_template_with_exercises(conn, row)


@app.put("/api/templates/{template_id}")
def update_template(template_id: int, payload: TemplatePayload, current_user: dict = Depends(require_auth)):
    clean_name = payload.name.strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Название шаблона не может быть пустым.")
    uid = current_user["id"]
    with get_db_connection() as conn:
        cur = conn.execute(
            "UPDATE workout_templates SET name = ? WHERE id = ? AND user_id = ?",
            (clean_name, template_id, uid),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Шаблон не найден.")
        conn.execute("DELETE FROM template_exercises WHERE template_id = ?", (template_id,))
        for idx, ex in enumerate(payload.exercises, start=1):
            ex_name = ex.exercise_name.strip()
            if not ex_name:
                continue
            t_sets, r_min, r_max, s_plan_json = _normalize_exercise_plan(ex)
            conn.execute(
                """
                INSERT INTO template_exercises
                (template_id, exercise_name, target_sets, target_rep_min, target_rep_max, sets_plan, sort_order)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (template_id, ex_name, t_sets, r_min, r_max, s_plan_json, idx),
            )
        conn.commit()
        row = conn.execute("SELECT id, name, sort_order FROM workout_templates WHERE id = ? AND user_id = ?", (template_id, uid)).fetchone()
        return _fetch_template_with_exercises(conn, row)


@app.delete("/api/templates/{template_id}")
def delete_template(template_id: int, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        cur = conn.execute("DELETE FROM workout_templates WHERE id = ? AND user_id = ?", (template_id, uid))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Шаблон не найден.")
    return {"status": "deleted", "id": template_id}


@app.get("/api/templates/{template_id}/last-sets")
def get_template_last_sets(template_id: int, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        tmpl = conn.execute(
            "SELECT id, name FROM workout_templates WHERE id = ? AND user_id = ?",
            (template_id, uid),
        ).fetchone()
        if tmpl is None:
            raise HTTPException(status_code=404, detail="Шаблон не найден.")
        last_workout = conn.execute(
            """
            SELECT id, date, ai_review FROM workouts
            WHERE user_id = ? AND (template_id = ? OR template_name = ?)
            ORDER BY date DESC, id DESC
            LIMIT 1
            """,
            (uid, template_id, tmpl["name"]),
        ).fetchone()
        if last_workout is None:
            return {"last_date": None, "exercises": {}, "ai_plan": {}}

        set_rows = conn.execute(
            """
            SELECT exercise_name, set_number, weight_kg, reps, set_type
            FROM workout_sets
            WHERE workout_id = ?
            ORDER BY id ASC
            """,
            (last_workout["id"],),
        ).fetchall()

    grouped: dict[str, list[dict]] = {}
    for s in set_rows:
        grouped.setdefault(s["exercise_name"], []).append(
            {
                "set_number": int(s["set_number"]),
                "weight_kg": round(float(s["weight_kg"]), 1),
                "reps": int(s["reps"]),
                "set_type": str(s["set_type"] or "work"),
            }
        )

    ai_plan: dict[str, dict] = {}
    if last_workout["ai_review"]:
        try:
            review_obj = json.loads(last_workout["ai_review"])
            for item in review_obj.get("next_workout_plan") or []:
                ex_name = str(item.get("exercise_name") or "").strip()
                if ex_name:
                    ai_plan[ex_name] = item
        except Exception:
            pass

    return {"last_date": last_workout["date"], "exercises": grouped, "ai_plan": ai_plan}


def _serialize_workout(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
    set_rows = conn.execute(
        """
        SELECT id, exercise_name, set_number, weight_kg, reps, set_type
        FROM workout_sets
        WHERE workout_id = ?
        ORDER BY id ASC
        """,
        (row["id"],),
    ).fetchall()
    sets_list = [
        {
            "id": s["id"],
            "exercise_name": s["exercise_name"],
            "set_number": int(s["set_number"]),
            "weight_kg": round(float(s["weight_kg"]), 1),
            "reps": int(s["reps"]),
            "set_type": str(s["set_type"] or "work"),
        }
        for s in set_rows
    ]
    total_tonnage = round(sum(s["weight_kg"] * s["reps"] for s in sets_list), 1)
    ai_review_obj = None
    if row["ai_review"]:
        try:
            ai_review_obj = json.loads(row["ai_review"])
        except json.JSONDecodeError:
            ai_review_obj = {"summary": row["ai_review"], "next_workout_plan": []}
    return {
        "id": row["id"],
        "date": row["date"],
        "template_id": row["template_id"],
        "template_name": row["template_name"],
        "duration_min": int(row["duration_min"]),
        "estimated_kcal": int(row["estimated_kcal"]),
        "total_tonnage": total_tonnage,
        "notes": row["notes"],
        "ai_review": ai_review_obj,
        "sets": sets_list,
    }


@app.get("/api/workouts")
def get_workouts(
    date: Optional[str] = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    current_user: dict = Depends(require_auth),
):
    target_date = date or dt_date.today().isoformat()
    uid = current_user["id"]
    with get_db_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM workouts WHERE user_id = ? AND date = ? ORDER BY id DESC",
            (uid, target_date),
        ).fetchall()
        return {"date": target_date, "workouts": [_serialize_workout(conn, r) for r in rows]}


@app.post("/api/workouts/finish", status_code=201)
def finish_workout(payload: WorkoutFinishPayload, current_user: dict = Depends(require_auth)):
    if not payload.sets:
        raise HTTPException(status_code=400, detail="Добавьте хотя бы один выполненный подход.")
    uid = current_user["id"]

    with get_db_connection() as conn:
        hist_rows = conn.execute(
            """
            SELECT id, date, duration_min
            FROM workouts
            WHERE user_id = ? AND (template_id = ? OR template_name = ?)
            ORDER BY date DESC, id DESC
            LIMIT 3
            """,
            (uid, payload.template_id, payload.template_name),
        ).fetchall()

        history_summary = []
        for hr in hist_rows:
            h_sets = conn.execute(
                "SELECT exercise_name, set_number, weight_kg, reps, set_type FROM workout_sets WHERE workout_id = ? ORDER BY id ASC",
                (hr["id"],),
            ).fetchall()
            history_summary.append(
                {
                    "date": hr["date"],
                    "duration_min": hr["duration_min"],
                    "sets": [dict(s) for s in h_sets],
                }
            )

    current_sets_dicts = [s.model_dump() for s in payload.sets]
    current_tonnage = round(sum(s.weight_kg * s.reps for s in payload.sets), 1)

    fallback_kcal = max(80, round(payload.duration_min * 5.2 + current_tonnage * 0.012))
    ai_review_data = {
        "estimated_kcal": fallback_kcal,
        "summary": f"Тренировка сохранена. Тоннаж: {current_tonnage} кг за {payload.duration_min} мин.",
        "next_workout_plan": [],
    }

    prompt_payload = {
        "template_name": payload.template_name,
        "duration_min": payload.duration_min,
        "current_tonnage_kg": current_tonnage,
        "current_sets": current_sets_dicts,
        "previous_workouts": history_summary,
    }

    try:
        parsed = _call_gemini_json(
            [f"Данные тренировки:\n{json.dumps(prompt_payload, ensure_ascii=False)}"],
            WORKOUT_REVIEW_PROMPT,
            temperature=0.25,
        )
        est_kcal = _to_non_negative_int(parsed.get("estimated_kcal", fallback_kcal), "estimated_kcal")
        summary = str(parsed.get("summary") or ai_review_data["summary"]).strip()
        raw_plan = parsed.get("next_workout_plan")
        plan_list = raw_plan if isinstance(raw_plan, list) else []
        ai_review_data = {
            "estimated_kcal": est_kcal,
            "summary": summary,
            "next_workout_plan": plan_list,
        }
    except HTTPException:
        pass

    with get_db_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO workouts (user_id, date, template_id, template_name, duration_min, estimated_kcal, notes, ai_review)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uid,
                payload.date,
                payload.template_id,
                payload.template_name.strip(),
                payload.duration_min,
                int(ai_review_data["estimated_kcal"]),
                payload.notes.strip(),
                json.dumps(ai_review_data, ensure_ascii=False),
            ),
        )
        wid = cur.lastrowid
        for s in payload.sets:
            conn.execute(
                """
                INSERT INTO workout_sets (workout_id, exercise_name, set_number, weight_kg, reps, set_type)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (wid, s.exercise_name.strip(), s.set_number, round(s.weight_kg, 1), s.reps, s.set_type),
            )
        conn.commit()
        row = conn.execute("SELECT * FROM workouts WHERE id = ? AND user_id = ?", (wid, uid)).fetchone()
        return _serialize_workout(conn, row)


@app.delete("/api/workouts/{workout_id}")
def delete_workout(workout_id: int, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        cur = conn.execute("DELETE FROM workouts WHERE id = ? AND user_id = ?", (workout_id, uid))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Тренировка не найдена.")
    return {"status": "deleted", "id": workout_id}


@app.get("/api/workouts/analytics")
def get_workout_analytics(
    template_id: Optional[int] = Query(default=None),
    exercise_name: Optional[str] = Query(default=None),
    current_user: dict = Depends(require_auth),
):
    uid = current_user["id"]
    with get_db_connection() as conn:
        if template_id is not None:
            tmpl = conn.execute(
                "SELECT name FROM workout_templates WHERE id = ? AND user_id = ?",
                (template_id, uid),
            ).fetchone()
            t_name = tmpl["name"] if tmpl else ""
            w_rows = conn.execute(
                """
                SELECT * FROM workouts
                WHERE user_id = ? AND (template_id = ? OR (? != '' AND template_name = ?))
                ORDER BY date DESC, id DESC
                LIMIT 15
                """,
                (uid, template_id, t_name, t_name),
            ).fetchall()
        else:
            w_rows = conn.execute(
                "SELECT * FROM workouts WHERE user_id = ? ORDER BY date DESC, id DESC LIMIT 15",
                (uid,),
            ).fetchall()

        history = []
        latest_plan = []
        latest_summary = ""
        all_exercises_set: set[str] = set()

        for idx, wr in enumerate(w_rows):
            serialized = _serialize_workout(conn, wr)
            for s in serialized["sets"]:
                all_exercises_set.add(s["exercise_name"])
            if idx == 0 and serialized.get("ai_review"):
                latest_plan = serialized["ai_review"].get("next_workout_plan") or []
                latest_summary = serialized["ai_review"].get("summary") or ""

            ex_filtered_sets = (
                [s for s in serialized["sets"] if s["exercise_name"] == exercise_name]
                if exercise_name
                else serialized["sets"]
            )
            if exercise_name and not ex_filtered_sets:
                continue

            max_weight = max((s["weight_kg"] for s in ex_filtered_sets), default=0.0)
            tonnage = round(sum(s["weight_kg"] * s["reps"] for s in ex_filtered_sets), 1)
            history.append(
                {
                    "id": serialized["id"],
                    "date": serialized["date"],
                    "template_name": serialized["template_name"],
                    "duration_min": serialized["duration_min"],
                    "estimated_kcal": serialized["estimated_kcal"],
                    "tonnage": tonnage,
                    "max_weight": max_weight,
                    "sets_count": len(ex_filtered_sets),
                }
            )

    return {
        "history": history,
        "exercises": sorted(all_exercises_set),
        "latest_summary": latest_summary,
        "next_workout_plan": latest_plan,
    }


# ==================== SLEEP ====================

class SleepLogPayload(BaseModel):
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    bed_time: str = Field(default="", max_length=10)
    wake_time: str = Field(default="", max_length=10)
    actual_hours: Optional[float] = Field(default=None, ge=0, le=24)
    nap_minutes: int = Field(default=0, ge=0, le=600)
    quality_note: str = Field(default="", max_length=300)


class SleepSettingsPayload(BaseModel):
    target_hours: float = Field(..., ge=3.0, le=14.0)
    fall_asleep_min: int = Field(..., ge=0, le=120)
    weekday_wake_times: dict[str, str]


class SleepExceptionPayload(BaseModel):
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    wake_time: str = Field(..., pattern=r"^\d{2}:\d{2}$")
    note: str = Field(default="", max_length=200)


def _calc_sleep_hours(bed_time: str, wake_time: str) -> float:
    if not (re.match(r"^\d{2}:\d{2}$", bed_time) and re.match(r"^\d{2}:\d{2}$", wake_time)):
        return 0.0
    bh, bm = map(int, bed_time.split(":"))
    wh, wm = map(int, wake_time.split(":"))
    bed_min = bh * 60 + bm
    wake_min = wh * 60 + wm
    if wake_min <= bed_min:
        wake_min += 24 * 60
    return round((wake_min - bed_min) / 60.0, 2)


def _subtract_minutes_hhmm(hhmm: str, mins_to_sub: int) -> str:
    h, m = map(int, hhmm.split(":"))
    total = (h * 60 + m - mins_to_sub) % (24 * 60)
    return f"{total // 60:02d}:{total % 60:02d}"


def _get_sleep_settings_dict(conn: sqlite3.Connection, user_id: int) -> dict:
    row = conn.execute(
        "SELECT target_hours, fall_asleep_min, weekday_wake_times FROM sleep_settings WHERE user_id = ?",
        (user_id,),
    ).fetchone()
    if row is None:
        return {
            "target_hours": 8.0,
            "fall_asleep_min": 15,
            "weekday_wake_times": {"0": "07:50", "1": "07:50", "2": "07:50", "3": "07:50", "4": "07:50", "5": "09:30", "6": "10:00"},
        }
    return {
        "target_hours": round(float(row["target_hours"]), 1),
        "fall_asleep_min": int(row["fall_asleep_min"]),
        "weekday_wake_times": json.loads(row["weekday_wake_times"]),
    }


@app.get("/api/sleep")
def get_sleep_overview(
    date: Optional[str] = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    current_user: dict = Depends(require_auth),
):
    target_date = date or dt_date.today().isoformat()
    uid = current_user["id"]
    dt_obj = dt_date.fromisoformat(target_date)
    tomorrow_obj = dt_obj + timedelta(days=1)
    tomorrow_str = tomorrow_obj.isoformat()
    tomorrow_weekday = str(tomorrow_obj.weekday())

    with get_db_connection() as conn:
        settings = _get_sleep_settings_dict(conn, uid)
        log_row = conn.execute(
            "SELECT * FROM sleep_logs WHERE user_id = ? AND date = ?",
            (uid, target_date),
        ).fetchone()
        recent_rows = conn.execute(
            "SELECT * FROM sleep_logs WHERE user_id = ? ORDER BY date DESC LIMIT 7",
            (uid,),
        ).fetchall()
        exc_rows = conn.execute(
            "SELECT * FROM sleep_exceptions WHERE user_id = ? ORDER BY date ASC",
            (uid,),
        ).fetchall()
        tomorrow_exc = conn.execute(
            "SELECT wake_time, note FROM sleep_exceptions WHERE user_id = ? AND date = ?",
            (uid, tomorrow_str),
        ).fetchone()

    wake_times_map = settings["weekday_wake_times"]
    if tomorrow_exc is not None:
        tomorrow_wake = tomorrow_exc["wake_time"]
        is_exception = True
        exception_note = tomorrow_exc["note"]
    else:
        tomorrow_wake = wake_times_map.get(tomorrow_weekday, "08:00")
        is_exception = False
        exception_note = ""

    target_mins = int(round(settings["target_hours"] * 60)) + settings["fall_asleep_min"]
    ideal_bed_time = _subtract_minutes_hhmm(tomorrow_wake, target_mins)
    cycle_5_bed = _subtract_minutes_hhmm(tomorrow_wake, 5 * 90 + settings["fall_asleep_min"])
    cycle_6_bed = _subtract_minutes_hhmm(tomorrow_wake, 6 * 90 + settings["fall_asleep_min"])

    actual_hours = round(float(log_row["actual_hours"]), 2) if log_row else 0.0
    nap_minutes = int(log_row["nap_minutes"]) if log_row else 0
    total_sleep_hours = round(actual_hours + nap_minutes / 60.0, 2)

    deficit = None
    if log_row is not None and total_sleep_hours < settings["target_hours"]:
        missing_total_min = int(round((settings["target_hours"] - total_sleep_hours) * 60))
        if missing_total_min > 0:
            deficit = {
                "missing_hours": missing_total_min // 60,
                "missing_minutes": missing_total_min % 60,
            }

    return {
        "date": target_date,
        "log": dict(log_row) if log_row else None,
        "total_sleep_hours": total_sleep_hours,
        "recent_logs": [dict(r) for r in recent_rows],
        "settings": settings,
        "exceptions": [dict(e) for e in exc_rows],
        "recommendation": {
            "tomorrow_date": tomorrow_str,
            "tomorrow_wake_time": tomorrow_wake,
            "is_exception": is_exception,
            "exception_note": exception_note,
            "ideal_bed_time": ideal_bed_time,
            "cycle_5_bed": cycle_5_bed,
            "cycle_6_bed": cycle_6_bed,
        },
        "deficit": deficit,
    }


@app.post("/api/sleep/logs")
def save_sleep_log(payload: SleepLogPayload, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    actual = payload.actual_hours
    if actual is None:
        actual = _calc_sleep_hours(payload.bed_time, payload.wake_time)
    with get_db_connection() as conn:
        existing = conn.execute(
            "SELECT * FROM sleep_logs WHERE user_id = ? AND date = ?",
            (uid, payload.date),
        ).fetchone()
        if existing and not payload.bed_time and not payload.wake_time and payload.actual_hours is None and payload.nap_minutes > 0:
            new_nap = int(existing["nap_minutes"]) + payload.nap_minutes
            conn.execute(
                "UPDATE sleep_logs SET nap_minutes = ? WHERE user_id = ? AND date = ?",
                (new_nap, uid, payload.date),
            )
        else:
            conn.execute(
                """
                INSERT INTO sleep_logs (user_id, date, bed_time, wake_time, actual_hours, nap_minutes, quality_note)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, date) DO UPDATE SET
                    bed_time = CASE WHEN excluded.bed_time != '' THEN excluded.bed_time ELSE sleep_logs.bed_time END,
                    wake_time = CASE WHEN excluded.wake_time != '' THEN excluded.wake_time ELSE sleep_logs.wake_time END,
                    actual_hours = CASE WHEN excluded.actual_hours > 0 THEN excluded.actual_hours ELSE sleep_logs.actual_hours END,
                    nap_minutes = sleep_logs.nap_minutes + excluded.nap_minutes,
                    quality_note = CASE WHEN excluded.quality_note != '' THEN excluded.quality_note ELSE sleep_logs.quality_note END
                """,
                (
                    uid,
                    payload.date,
                    payload.bed_time.strip(),
                    payload.wake_time.strip(),
                    round(float(actual), 2),
                    payload.nap_minutes,
                    payload.quality_note.strip(),
                ),
            )
        conn.commit()
    return get_sleep_overview(date=payload.date, current_user=current_user)


@app.delete("/api/sleep/logs/{log_id}")
def delete_sleep_log(log_id: int, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        cur = conn.execute("DELETE FROM sleep_logs WHERE id = ? AND user_id = ?", (log_id, uid))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Запись сна не найдена.")
    return {"status": "deleted", "id": log_id}


@app.post("/api/sleep/settings")
def update_sleep_settings(payload: SleepSettingsPayload, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    cleaned_map = {}
    for day_idx in range(7):
        key = str(day_idx)
        val = str(payload.weekday_wake_times.get(key, "08:00")).strip()
        if not re.match(r"^\d{2}:\d{2}$", val):
            raise HTTPException(status_code=400, detail=f"Неверный формат времени для дня {key}.")
        cleaned_map[key] = val

    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO sleep_settings (user_id, target_hours, fall_asleep_min, weekday_wake_times)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                target_hours = excluded.target_hours,
                fall_asleep_min = excluded.fall_asleep_min,
                weekday_wake_times = excluded.weekday_wake_times
            """,
            (uid, round(payload.target_hours, 1), payload.fall_asleep_min, json.dumps(cleaned_map)),
        )
        conn.commit()
        return _get_sleep_settings_dict(conn, uid)


@app.post("/api/sleep/exceptions")
def save_sleep_exception(payload: SleepExceptionPayload, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO sleep_exceptions (user_id, date, wake_time, note)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id, date) DO UPDATE SET
                wake_time = excluded.wake_time,
                note = excluded.note
            """,
            (uid, payload.date, payload.wake_time, payload.note.strip()),
        )
        conn.commit()
        rows = conn.execute("SELECT * FROM sleep_exceptions WHERE user_id = ? ORDER BY date ASC", (uid,)).fetchall()
    return {"exceptions": [dict(r) for r in rows]}


@app.delete("/api/sleep/exceptions/{exception_id}")
def delete_sleep_exception(exception_id: int, current_user: dict = Depends(require_auth)):
    uid = current_user["id"]
    with get_db_connection() as conn:
        cur = conn.execute("DELETE FROM sleep_exceptions WHERE id = ? AND user_id = ?", (exception_id, uid))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Исключение не найдено.")
    return {"status": "deleted", "id": exception_id}


@app.get("/")
def read_index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/sw.js")
def read_sw():
    return FileResponse(
        STATIC_DIR / "sw.js",
        media_type="application/javascript",
        headers={"Service-Worker-Allowed": "/"},
    )


@app.get("/manifest.json")
def read_manifest():
    return FileResponse(STATIC_DIR / "manifest.json", media_type="application/manifest+json")


STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("main:app", host=host, port=port, reload=True)
