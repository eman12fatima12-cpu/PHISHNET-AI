"""
PHISHNET AI — Reference Python FastAPI + SQLite REST Backend
Run locally in VS Code: uvicorn app.main:app --reload --port 8000
"""

import sqlite3
from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(title="PHISHNET AI API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)


class EmailRequest(BaseModel):
    subject: str = ""
    sender: str = ""
    content: str = Field(..., min_length=10, max_length=250000)


class UrlRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)


@app.get("/api/health")
def health():
    return {"status": "ok", "engine": "FastAPI + Scikit-learn"}


@app.post("/api/analyze/url")
def analyze_url_endpoint(payload: UrlRequest):
    parsed = urlparse(payload.url if payload.url.startswith(("http://", "https://")) else f"http://{payload.url}")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Invalid HTTP/HTTPS URL")
    return {
        "url": parsed.geturl(),
        "domain": parsed.hostname,
        "protocol": parsed.scheme,
        "length": len(payload.url),
    }
