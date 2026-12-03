"""Асинхронные API-тесты регистрации, входа и работы с профилем."""

import pytest
import pytest_asyncio
import httpx
from httpx import ASGITransport

from app import create_app

API_URL = "http://testserver/api"

USER_DATA = {
    "username": "testuser",
    "password": "testpass123",
    "email": "testuser@example.com",
    "name": "Test User",
}


@pytest_asyncio.fixture
async def api_client(event_loop):
    """Создаёт изолированное приложение и асинхронный HTTP-клиент для теста."""
    app = create_app()
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client


async def register_test_user(client: httpx.AsyncClient) -> str:
    response = await client.post(f"{API_URL}/register", json=USER_DATA)
    assert response.status_code == 201, response.text
    return response.json()["access_token"]


@pytest.mark.asyncio
async def test_register_returns_created_response_and_token(api_client, event_loop):
    response = await api_client.post(f"{API_URL}/register", json=USER_DATA)

    assert response.status_code == 201
    assert response.json()["token_type"] == "bearer"
    assert response.json()["access_token"]


@pytest.mark.asyncio
async def test_register_rejects_duplicate_username(api_client, event_loop):
    await register_test_user(api_client)

    response = await api_client.post(f"{API_URL}/register", json=USER_DATA)

    assert response.status_code == 409
    assert response.json()["detail"] == "Username already exists"


@pytest.mark.parametrize(
    "invalid_data",
    [
        {**USER_DATA, "username": ""},
        {**USER_DATA, "password": "123"},
    ],
)
@pytest.mark.asyncio
async def test_register_rejects_invalid_input(api_client, event_loop, invalid_data):
    response = await api_client.post(f"{API_URL}/register", json=invalid_data)

    assert response.status_code == 422


@pytest.mark.asyncio
async def test_login_returns_access_token(api_client, event_loop):
    await register_test_user(api_client)

    response = await api_client.post(
        f"{API_URL}/login",
        json={"username": USER_DATA["username"], "password": USER_DATA["password"]},
    )

    assert response.status_code == 200
    assert response.json()["access_token"]


@pytest.mark.asyncio
async def test_login_rejects_wrong_password(api_client, event_loop):
    await register_test_user(api_client)

    response = await api_client.post(
        f"{API_URL}/login",
        json={"username": USER_DATA["username"], "password": "wrongpass"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password"


@pytest.mark.asyncio
async def test_get_profile_returns_user_data(api_client, event_loop):
    access_token = await register_test_user(api_client)

    response = await api_client.get(
        f"{API_URL}/profile",
        headers={"Authorization": f"Bearer {access_token}"},
    )

    assert response.status_code == 200
    assert response.json() == {
        "username": USER_DATA["username"],
        "email": USER_DATA["email"],
        "name": USER_DATA["name"],
    }


@pytest.mark.asyncio
async def test_get_profile_rejects_missing_token(api_client, event_loop):
    response = await api_client.get(f"{API_URL}/profile")

    assert response.status_code == 401
    assert response.json()["detail"] == "Authorization token required"


@pytest.mark.asyncio
async def test_update_profile_returns_updated_data(api_client, event_loop):
    access_token = await register_test_user(api_client)
    updated_data = {"email": "updated@example.com", "name": "Updated User"}

    response = await api_client.put(
        f"{API_URL}/profile",
        headers={"Authorization": f"Bearer {access_token}"},
        json=updated_data,
    )

    assert response.status_code == 200
    assert response.json() == {
        "username": USER_DATA["username"],
        **updated_data,
    }


@pytest.mark.asyncio
async def test_update_profile_rejects_missing_token(api_client, event_loop):
    response = await api_client.put(
        f"{API_URL}/profile",
        json={"email": "updated@example.com", "name": "Updated User"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Authorization token required"
