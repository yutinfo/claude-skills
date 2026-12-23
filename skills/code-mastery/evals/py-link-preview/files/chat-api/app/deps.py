from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.store import MessageStore


@dataclass(frozen=True, slots=True)
class User:
    id: int
    workspace_id: int


_bearer = HTTPBearer(auto_error=False)

# Stand-in for the session service until it is wired up.
_SESSIONS: dict[str, User] = {
    "dev-token-alice": User(id=1, workspace_id=10),
    "dev-token-bob": User(id=2, workspace_id=20),
}


async def _lookup_session(token: str) -> User | None:
    return _SESSIONS.get(token)


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> User:
    user = await _lookup_session(credentials.credentials) if credentials else None
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def get_store(request: Request) -> MessageStore:
    return request.app.state.messages
