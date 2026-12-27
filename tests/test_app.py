import os
import sys
import tempfile
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from train import train  # noqa: E402

# A tiny made-up data set, only to test that the code works.
tmp = Path(tempfile.mkdtemp())
rows = []
for i in range(40):
    rows.append((f"urgent verify your password account suspended click now {i}", "Phishing Email"))
    rows.append((f"meeting notes attached for the project review on monday {i}", "Safe Email"))
pd.DataFrame(rows, columns=["Email Text", "Email Type"]).to_csv(tmp / "data.csv", index=False)
train(tmp / "data.csv", str(tmp / "model.joblib"))

os.environ.update(
    JWT_SECRET="test-secret-that-is-long-enough-123456",
    DB_PATH=str(tmp / "test.db"),
    MODEL_PATH=str(tmp / "model.joblib"),
    LLM_BASE_URL="",
)

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app, hits  # noqa: E402
from app.urlcheck import check_url  # noqa: E402

client = TestClient(app)


def signup(email):
    res = client.post("/api/register", json={"email": email, "password": "password123"})
    return {"Authorization": f"Bearer {res.json()['token']}"}


def test_url_checks():
    assert check_url("http://192.168.1.5/login")["score"] >= 40
    assert check_url("https://paypa1-secure.example.com")["score"] >= 40
    assert check_url("https://www.google.com")["score"] == 0


def test_scan_needs_login():
    assert client.post("/api/scan", json={"text": "hello there"}).status_code in (401, 403)


def test_scan_and_private_history():
    asha, ravi = signup("asha@x.com"), signup("ravi@x.com")
    res = client.post("/api/scan", headers=asha,
                      json={"text": "Urgent: verify your password at http://192.168.1.5/login"})
    assert res.status_code == 200
    assert res.json()["score"] >= 40
    assert res.json()["explained_by"] == "rules"
    assert len(client.get("/api/history", headers=asha).json()["scans"]) == 1
    assert client.get("/api/history", headers=ravi).json()["scans"] == []


def test_wrong_password_and_rate_limit():
    hits.clear()
    signup("meena@x.com")
    codes = [client.post("/api/login", json={"email": "meena@x.com", "password": "wrongpass1"}).status_code
             for _ in range(12)]
    assert codes[0] == 401
    assert codes[-1] == 429
