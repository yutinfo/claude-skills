from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.deps import User, get_current_user
from app.main import app


@pytest.fixture
def client() -> Iterator[TestClient]:
    app.dependency_overrides[get_current_user] = lambda: User(id=1, workspace_id=10)
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_post_then_list_messages(client: TestClient) -> None:
    created = client.post("/api/channels/7/messages", json={"body": "  hello there  "})
    assert created.status_code == 201
    assert created.json()["body"] == "hello there"
    assert created.json()["author_id"] == 1

    listed = client.get("/api/channels/7/messages", params={"limit": 10})
    assert listed.status_code == 200
    assert [m["body"] for m in listed.json()] == ["hello there"]

    assert client.get("/api/channels/8/messages").json() == []
