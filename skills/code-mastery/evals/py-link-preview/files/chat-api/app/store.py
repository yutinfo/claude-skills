from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import count


@dataclass(frozen=True, slots=True)
class Message:
    id: int
    workspace_id: int
    channel_id: int
    author_id: int
    body: str
    created_at: datetime


class MessageStore:
    """In-memory message store. One instance per app, created in the lifespan."""

    def __init__(self) -> None:
        self._by_channel: dict[tuple[int, int], list[Message]] = defaultdict(list)
        self._ids = count(1)

    def add(self, *, workspace_id: int, channel_id: int, author_id: int, body: str) -> Message:
        message = Message(
            id=next(self._ids),
            workspace_id=workspace_id,
            channel_id=channel_id,
            author_id=author_id,
            body=body,
            created_at=datetime.now(UTC),
        )
        self._by_channel[(workspace_id, channel_id)].append(message)
        return message

    def latest(self, *, workspace_id: int, channel_id: int, limit: int) -> list[Message]:
        messages = self._by_channel.get((workspace_id, channel_id), [])
        return messages[-limit:]
