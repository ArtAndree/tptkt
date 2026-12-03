"""Минимальный FastAPI API для демонстрации асинхронных тестов профиля."""

import hashlib
import secrets
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field


class RegistrationData(BaseModel):
    username: str = Field(min_length=3, max_length=40)
    password: str = Field(min_length=6, max_length=128)
    email: str = Field(min_length=5, max_length=120)
    name: str = Field(min_length=1, max_length=80)


class LoginData(BaseModel):
    username: str
    password: str


class ProfileUpdate(BaseModel):
    email: Optional[str] = Field(default=None, min_length=5, max_length=120)
    name: Optional[str] = Field(default=None, min_length=1, max_length=80)


def _hash_password(password: str, salt: Optional[bytes] = None) -> tuple[str, str]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 120_000)
    return salt.hex(), digest.hex()


def create_app() -> FastAPI:
    app = FastAPI(title="Profile API", version="1.0.0")
    app.state.users = {}
    app.state.tokens = {}

    def get_authenticated_user(authorization: Optional[str]):
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Authorization token required")
        token = authorization.removeprefix("Bearer ")
        username = app.state.tokens.get(token)
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid access token")
        return app.state.users[username]

    def create_access_token(username: str) -> str:
        token = secrets.token_urlsafe(24)
        app.state.tokens[token] = username
        return token

    @app.post("/api/register", status_code=status.HTTP_201_CREATED)
    async def register(data: RegistrationData):
        if data.username in app.state.users:
            raise HTTPException(status_code=409, detail="Username already exists")
        salt, password_hash = _hash_password(data.password)
        app.state.users[data.username] = {
            "username": data.username,
            "email": data.email,
            "name": data.name,
            "password_salt": salt,
            "password_hash": password_hash,
        }
        return {"access_token": create_access_token(data.username), "token_type": "bearer"}

    @app.post("/api/login")
    async def login(data: LoginData):
        user = app.state.users.get(data.username)
        if user is None:
            raise HTTPException(status_code=401, detail="Invalid username or password")
        salt, password_hash = _hash_password(data.password, bytes.fromhex(user["password_salt"]))
        if not secrets.compare_digest(password_hash, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid username or password")
        return {"access_token": create_access_token(data.username), "token_type": "bearer"}

    @app.get("/api/profile")
    async def get_profile(authorization: Optional[str] = Header(default=None)):
        user = get_authenticated_user(authorization)
        return {key: user[key] for key in ("username", "email", "name")}

    @app.put("/api/profile")
    async def update_profile(
        data: ProfileUpdate,
        authorization: Optional[str] = Header(default=None),
    ):
        user = get_authenticated_user(authorization)
        updates = data.model_dump(exclude_unset=True)
        user.update({key: value for key, value in updates.items() if value is not None})
        return {key: user[key] for key in ("username", "email", "name")}

    return app


app = create_app()
