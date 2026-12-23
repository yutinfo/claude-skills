from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, ConfigDict, Field

from app.deps import User, get_current_user, get_store
from app.store import MessageStore

router = APIRouter(prefix="/api/channels", tags=["messages"])


class MessageIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    body: str = Field(min_length=1, max_length=4000)


class MessageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    channel_id: int
    author_id: int
    body: str
    created_at: datetime


@router.get("/{channel_id}/messages", response_model=list[MessageOut])
async def list_messages(
    channel_id: int,
    user: Annotated[User, Depends(get_current_user)],
    store: Annotated[MessageStore, Depends(get_store)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
):
    return store.latest(workspace_id=user.workspace_id, channel_id=channel_id, limit=limit)


@router.post(
    "/{channel_id}/messages",
    response_model=MessageOut,
    status_code=status.HTTP_201_CREATED,
)
async def post_message(
    channel_id: int,
    payload: MessageIn,
    user: Annotated[User, Depends(get_current_user)],
    store: Annotated[MessageStore, Depends(get_store)],
):
    return store.add(
        workspace_id=user.workspace_id,
        channel_id=channel_id,
        author_id=user.id,
        body=payload.body,
    )
