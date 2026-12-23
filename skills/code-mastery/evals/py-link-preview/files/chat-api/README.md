# chat-api

Backend API for the team chat app (web and mobile clients talk to it).

## Setup

```
uv sync
uv run uvicorn app.main:app --reload
uv run pytest
```

## Layout

- `app/main.py` - app factory, lifespan, router registration
- `app/deps.py` - shared dependencies (`get_current_user`, `get_store`)
- `app/store.py` - message store (in memory for now)
- `app/routers/` - one module per resource, all mounted under `/api`
- `tests/` - pytest, `TestClient` with dependency overrides

Clients send `Authorization: Bearer <token>`.
