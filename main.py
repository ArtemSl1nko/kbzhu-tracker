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
from datetime import date as dt_date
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
    return conn


def init_db() -> None:
    with get_db_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS meals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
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
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_meals_date ON meals (date)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY,
                daily_calories INTEGER NOT NULL DEFAULT 2400,
                daily_protein REAL NOT NULL DEFAULT 180,
                daily_fats REAL NOT NULL DEFAULT 75,
                daily_carbs REAL NOT NULL DEFAULT 250
            )
            """
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO settings (id, daily_calories, daily_protein, daily_fats, daily_carbs)
            VALUES (1, 2400, 180, 75, 250)
            """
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


def _create_session_token(username: str) -> str:
    payload = {"u": username, "exp": int(time.time()) + SESSION_TTL_SECONDS}
    payload_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
    sig = hmac.new(_get_secret_key(), payload_b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{payload_b64}.{sig_b64}"


def _verify_session_token(token: Optional[str]) -> Optional[str]:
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

        expected_user, _ = _get_auth_credentials()
        token_user = str(payload.get("u", ""))
        if not hmac.compare_digest(token_user.encode("utf-8"), expected_user.encode("utf-8")):
            return None
        return token_user
    except Exception:
        return None


def require_auth(request: Request) -> str:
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


def _get_settings_dict(conn: sqlite3.Connection) -> dict:
    row = conn.execute(
        "SELECT daily_calories, daily_protein, daily_fats, daily_carbs FROM settings WHERE id = 1"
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
    expected_user, expected_pass = _get_auth_credentials()
    user_ok = hmac.compare_digest(payload.username.encode("utf-8"), expected_user.encode("utf-8"))
    pass_ok = hmac.compare_digest(payload.password.encode("utf-8"), expected_pass.encode("utf-8"))
    if not (user_ok and pass_ok):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")

    token = _create_session_token(expected_user)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_is_secure_request(request),
        path="/",
    )
    return {"ok": True}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_is_secure_request(request),
    )
    return {"ok": True}


@app.get("/api/me")
def get_me(_: str = Depends(require_auth)):
    return {"authenticated": True}


@app.post("/api/analyze", response_model=AnalyzeResponse)
async def analyze_meal(
    text: str = Form(default=""),
    image: Optional[UploadFile] = File(default=None),
    _: str = Depends(require_auth),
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
    _: str = Depends(require_auth),
):
    target_date = date or dt_date.today().isoformat()
    with get_db_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, date, time, name, weight_g, calories, protein, fats, carbs
            FROM meals
            WHERE date = ?
            ORDER BY time ASC, id ASC
            """,
            (target_date,),
        ).fetchall()
        meals = [_row_to_meal_dict(r) for r in rows]
        totals = {
            "calories": sum(m["calories"] for m in meals),
            "protein": round(sum(m["protein"] for m in meals), 1),
            "fats": round(sum(m["fats"] for m in meals), 1),
            "carbs": round(sum(m["carbs"] for m in meals), 1),
        }
        settings = _get_settings_dict(conn)
    return {
        "date": target_date,
        "meals": meals,
        "totals": totals,
        "settings": settings,
    }


@app.post("/api/meals", status_code=201)
def create_meal(payload: MealPayload, _: str = Depends(require_auth)):
    clean_name = payload.name.strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Название блюда не может быть пустым.")

    with get_db_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO meals (date, time, name, weight_g, calories, protein, fats, carbs)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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
            ),
        )
        conn.commit()
        row = conn.execute(
            "SELECT id, date, time, name, weight_g, calories, protein, fats, carbs FROM meals WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()
    return _row_to_meal_dict(row)


@app.put("/api/meals/{meal_id}")
def update_meal(meal_id: int, payload: MealPayload, _: str = Depends(require_auth)):
    clean_name = payload.name.strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Название блюда не может быть пустым.")

    with get_db_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE meals
            SET date = ?, time = ?, name = ?, weight_g = ?, calories = ?, protein = ?, fats = ?, carbs = ?
            WHERE id = ?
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
            ),
        )
        conn.commit()
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Запись не найдена.")
        row = conn.execute(
            "SELECT id, date, time, name, weight_g, calories, protein, fats, carbs FROM meals WHERE id = ?",
            (meal_id,),
        ).fetchone()
    return _row_to_meal_dict(row)


@app.delete("/api/meals/{meal_id}")
def delete_meal(meal_id: int, _: str = Depends(require_auth)):
    with get_db_connection() as conn:
        cursor = conn.execute("DELETE FROM meals WHERE id = ?", (meal_id,))
        conn.commit()
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Запись не найдена.")
    return {"status": "deleted", "id": meal_id}


@app.get("/api/settings")
def get_settings(_: str = Depends(require_auth)):
    with get_db_connection() as conn:
        return _get_settings_dict(conn)


@app.post("/api/settings")
def update_settings(payload: SettingsPayload, _: str = Depends(require_auth)):
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT INTO settings (id, daily_calories, daily_protein, daily_fats, daily_carbs)
            VALUES (1, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                daily_calories = excluded.daily_calories,
                daily_protein = excluded.daily_protein,
                daily_fats = excluded.daily_fats,
                daily_carbs = excluded.daily_carbs
            """,
            (
                payload.daily_calories,
                round(payload.daily_protein, 1),
                round(payload.daily_fats, 1),
                round(payload.daily_carbs, 1),
            ),
        )
        conn.commit()
        return _get_settings_dict(conn)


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
