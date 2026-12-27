import os
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import closing
from pathlib import Path

import bcrypt
import joblib
import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .llm import explain
from .urlcheck import check_text

load_dotenv()
SECRET = os.getenv("JWT_SECRET", "")
if len(SECRET) < 32:
    raise RuntimeError("Set JWT_SECRET (32+ characters) in .env")

ROOT = Path(__file__).resolve().parent.parent
DB = os.getenv("DB_PATH", str(ROOT / "phishguard.db"))
MODEL_PATH = Path(os.getenv("MODEL_PATH", ROOT / "model" / "phishing.joblib"))
# Only load a model file that you trained yourself: joblib files can run code.
model = joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None


def query(sql, args=()):
    with closing(sqlite3.connect(DB)) as db:
        with db:
            return db.execute(sql, args).fetchall()


query("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password BLOB)")
query(
    "CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, user_id INTEGER, preview TEXT, "
    "score INTEGER, verdict TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP)"
)

app = FastAPI(title="PhishGuard")

# Simple in-memory rate limit per IP and action. It resets when the server restarts.
hits = defaultdict(deque)


def limit(name, count, seconds=60):
    def check(request: Request):
        key = (name, request.client.host if request.client else "?")
        now = time.monotonic()
        while hits[key] and now - hits[key][0] > seconds:
            hits[key].popleft()
        if len(hits[key]) >= count:
            raise HTTPException(429, "Too many requests. Try again in a minute.")
        hits[key].append(now)

    return Depends(check)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    if not request.url.path.startswith(("/docs", "/openapi")):
        response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response


class Account(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=200)
    password: str = Field(min_length=8, max_length=72)


class Scan(BaseModel):
    text: str = Field(min_length=5, max_length=20000)


def token_for(user_id):
    return jwt.encode({"sub": str(user_id), "exp": int(time.time()) + 7200}, SECRET, algorithm="HS256")


def current_user(auth: HTTPAuthorizationCredentials = Depends(HTTPBearer())):
    try:
        return int(jwt.decode(auth.credentials, SECRET, algorithms=["HS256"])["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(401, "Please log in again")


@app.post("/api/register", status_code=201, dependencies=[limit("register", 10)])
def register(account: Account):
    secret = account.password.encode()
    if len(secret) > 72:
        raise HTTPException(422, "Password is too long")
    try:
        query("INSERT INTO users (email, password) VALUES (?, ?)",
              (account.email.lower(), bcrypt.hashpw(secret, bcrypt.gensalt())))
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Email already registered")
    return login(account)


@app.post("/api/login", dependencies=[limit("login", 10)])
def login(account: Account):
    rows = query("SELECT id, password FROM users WHERE email = ?", (account.email.lower(),))
    secret = account.password.encode()
    if not rows or len(secret) > 72 or not bcrypt.checkpw(secret, rows[0][1]):
        raise HTTPException(401, "Invalid email or password")
    return {"token": token_for(rows[0][0])}


@app.post("/api/scan", dependencies=[limit("scan", 20)])
def scan(body: Scan, user_id: int = Depends(current_user)):
    if model is None:
        raise HTTPException(503, "No model yet. Run: python train.py data/Phishing_Email.csv")
    probability = float(model.predict_proba([body.text])[0][1])
    links = check_text(body.text)
    link_score = max((link["score"] for link in links), default=0)
    # The higher signal wins, so a bad link is not hidden by polite wording.
    score = round(max(probability * 100, link_score))
    verdict = "high risk" if score >= 70 else "suspicious" if probability >= 0.5 or link_score >= 40 else "low risk"
    reasons = list(dict.fromkeys(r for link in links for r in link["reasons"]))
    explanation, source = explain(body.text, verdict, score, reasons)
    query("INSERT INTO scans (user_id, preview, score, verdict) VALUES (?, ?, ?, ?)",
          (user_id, body.text[:80], score, verdict))
    return {
        "score": score,
        "verdict": verdict,
        "model_probability": round(probability, 3),
        "links": links,
        "explanation": explanation,
        "explained_by": source,
    }


@app.get("/api/history")
def history(user_id: int = Depends(current_user)):
    rows = query("SELECT preview, score, verdict, created FROM scans WHERE user_id = ? ORDER BY id DESC LIMIT 20",
                 (user_id,))
    counts = dict(query("SELECT verdict, COUNT(*) FROM scans WHERE user_id = ? GROUP BY verdict", (user_id,)))
    return {"counts": counts,
            "scans": [dict(zip(("preview", "score", "verdict", "created"), row)) for row in rows]}


app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@app.get("/")
def home():
    return FileResponse(ROOT / "static" / "index.html")
