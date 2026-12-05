"""NextShield API and operator UI; session state is process-local RAM only."""
from __future__ import annotations
import asyncio
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
import hmac
import os
import secrets
from threading import RLock
import time
from typing import Optional
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from .engine import MaskEngine
from .auth import authenticate

MAX_SESSIONS = 500
MAX_TEXT = 16000
TTL = 900

@dataclass
class Session:
    key: str
    owner: str
    engine: MaskEngine = field(default_factory=MaskEngine)
    expires_at: float = field(default_factory=lambda: time.monotonic() + TTL)

sessions: dict[str, Session] = {}
lock = RLock()

def _cleanup() -> None:
    now = time.monotonic()
    for sid in [s for s, v in sessions.items() if v.expires_at < now]:
        del sessions[sid]

def session_get(sid: str, key: str, owner: str) -> Session:
    with lock:
        _cleanup()
        item = sessions.get(sid)
        if not item or item.owner != owner or not hmac.compare_digest(item.key.encode(), key.encode()):
            raise HTTPException(404, 'unknown_session')
        item.expires_at = time.monotonic() + TTL
        return item

class EncodeInput(BaseModel):
    text: str = Field(min_length=1, max_length=MAX_TEXT)
    manual_terms: list[str] = Field(default_factory=list, max_length=50)
    session_id: Optional[str] = Field(default=None, max_length=64)
    restore_key: Optional[str] = Field(default=None, max_length=128)

class DecodeInput(BaseModel):
    text: str = Field(max_length=48000)
    session_id: str = Field(min_length=1, max_length=64)
    restore_key: str = Field(min_length=1, max_length=128)

@asynccontextmanager
async def lifespan(app):
    async def expire():
        while True:
            await asyncio.sleep(15)
            with lock:
                _cleanup()
    task = asyncio.create_task(expire())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        with lock:
            sessions.clear()

app = FastAPI(lifespan=lifespan, title='NextShield', version='0.2.0', docs_url=None, redoc_url=None, openapi_url=None)
app.mount('/static', StaticFiles(directory=os.path.join(os.path.dirname(__file__), 'static')), name='static')

@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    # Never echo invalid values (which may contain personal data).
    return JSONResponse(status_code=422, content={'detail': 'invalid_request'})

@app.middleware('http')
async def privacy_headers(request, call_next):
    response = await call_next(request)
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Content-Security-Policy'] = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    return response

@app.get('/')
def ui():
    return FileResponse(os.path.join(os.path.dirname(__file__), 'static', 'index.html'))

@app.get('/healthz')
def health():
    return {'status': 'ok'}

@app.post('/api/v1/mask', include_in_schema=False)
@app.post('/api/v1/encode')
def encode(payload: EncodeInput, owner: str = Depends(authenticate)):
    if any(len(x) > 250 or len(x) < 2 for x in payload.manual_terms):
        raise HTTPException(422, 'invalid_manual_term')
    with lock:
        _cleanup()
        if payload.session_id or payload.restore_key:
            if not payload.session_id or not payload.restore_key:
                raise HTTPException(422, 'session_credentials_required')
            session = session_get(payload.session_id, payload.restore_key, owner)
            sid = payload.session_id
        else:
            if len(sessions) >= MAX_SESSIONS:
                raise HTTPException(429, 'session_capacity_reached')
            sid = secrets.token_urlsafe(24)
            session = Session(key=secrets.token_urlsafe(32), owner=owner)
        try:
            masked, counts = session.engine.mask(payload.text, payload.manual_terms)
        except ValueError as exc:
            # Do not echo text or token values.
            raise HTTPException(422, str(exc)) from None
        sessions[sid] = session
        return {'masked_text': masked, 'session_id': sid, 'restore_key': session.key,
                'counts': counts, 'review_required': True, 'expires_in_seconds': TTL}

@app.post('/api/v1/restore', include_in_schema=False)
@app.post('/api/v1/decode')
def decode(payload: DecodeInput, owner: str = Depends(authenticate)):
    with lock:
        session = session_get(payload.session_id, payload.restore_key, owner)
        text, count, unresolved = session.engine.restore(payload.text)
    return {'text': text, 'restored_count': count, 'unresolved_tokens': unresolved}

@app.delete('/api/v1/sessions/{sid}')
def delete(sid: str, x_nextshield_session_key: str = Header(default=''), owner: str = Depends(authenticate)):
    with lock:
        session_get(sid, x_nextshield_session_key, owner)
        del sessions[sid]
    return {'deleted': True}


@app.get('/api/v1/sessions/{sid}/dictionary')
def dictionary(sid: str, x_nextshield_session_key: str = Header(default=''), owner: str = Depends(authenticate)):
    # Only the authenticated browser owner can inspect original values; never part of model payloads.
    if not owner.startswith('user:'):
        raise HTTPException(403, 'user_session_required')
    with lock:
        session = session_get(sid, x_nextshield_session_key, owner)
        return {'entries': [{'token': token, 'value': value, 'kind': session.engine.kinds[token]}
                            for token, value in session.engine.mapping.items()]}
