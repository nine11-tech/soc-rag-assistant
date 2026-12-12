"""#123 (RT-01, COR-11): a lone UTF-16 surrogate escape gets 400 invalid_json, not 500."""

import pytest
from fastapi.testclient import TestClient

from api.limits import has_lone_surrogate
from api.main import app

client = TestClient(app)
JSON = {"content-type": "application/json"}


@pytest.mark.parametrize(
    "text",
    [
        r'"\ud800"',
        r'"\udc00"',
        r'"\uD800x"',
        r'"\udc00\ud800"',
        r'"\ud800\ud800"',
        r'"a\ud800"',
        r'"\ud800\n"',
    ],
)
def test_unpaired_surrogate_is_found(text: str) -> None:
    assert has_lone_surrogate(('{"k": ' + text + "}").encode())


def test_unpaired_surrogate_in_a_key_is_found() -> None:
    assert has_lone_surrogate(rb'{"\ud800": 1}')


@pytest.mark.parametrize(
    "text",
    [r'"😀"', r'"😀"', r'"\\ud800"', r'"é"', '"plain"', r'"\u12"'],
)
def test_valid_text_is_not_flagged(text: str) -> None:
    assert not has_lone_surrogate(('{"k": ' + text + "}").encode())


@pytest.mark.parametrize("route", ["/analyze", "/chat", "/retrieve"])
def test_lone_surrogate_returns_invalid_json(route: str) -> None:
    body = b'{"source": "json", "language": "en", "alert": {"CommandLine": "\\ud800"}}'
    response = client.post(route, content=body, headers=JSON)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_json"


def test_valid_surrogate_pair_still_analyzed() -> None:
    body = b'{"source": "json", "language": "en", "alert": {"CommandLine": "\\ud83d\\ude00"}}'
    response = client.post("/analyze", content=body, headers=JSON)
    assert response.status_code == 200
