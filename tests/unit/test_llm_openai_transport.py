"""The OpenAI-compatible chat transport (DeepSeek by default), exercised against a real loopback HTTP server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from mcpeval.llm import (
    DEFAULT_LIVE_BASE_URL,
    DEFAULT_LIVE_MODEL,
    LiveLLMClient,
    LLMConfigError,
    LLMTransportError,
    openai_chat_transport,
)
from tests.helpers import SECRET


class _Provider:
    """A loopback chat-completions endpoint that records requests and serves scripted replies."""

    def __init__(self):
        self.requests = []
        self.replies = []
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                provider.requests.append({"path": self.path, "headers": dict(self.headers), "body": json.loads(body)})
                status, payload = provider.replies.pop(0) if provider.replies else (500, {"error": "no reply"})
                data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def provider():
    p = _Provider()
    yield p
    p.close()


def completion(content, finish="stop", refusal=None, usage=(12, 7)):
    message = {"role": "assistant", "content": content}
    if refusal is not None:
        message["refusal"] = refusal
    return {
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": usage[0], "completion_tokens": usage[1]},
    }


def test_the_defaults_name_deepseek():
    assert DEFAULT_LIVE_BASE_URL == "https://api.deepseek.com"
    assert DEFAULT_LIVE_MODEL == "deepseek-flash"


def test_a_completion_returns_text_and_tokens_and_sends_the_key_only_as_a_bearer_header(provider):
    provider.replies.append((200, completion('{"tools": []}')))
    transport = openai_chat_transport(provider.url, "some-model")
    response = transport("the prompt", SECRET)
    assert response.text == '{"tools": []}' and not response.refusal
    assert (response.tokens_in, response.tokens_out) == (12, 7)
    sent = provider.requests[0]
    assert sent["path"] == "/chat/completions"
    assert sent["headers"]["Authorization"] == f"Bearer {SECRET}"
    assert sent["body"]["model"] == "some-model"
    assert sent["body"]["messages"] == [{"role": "user", "content": "the prompt"}]
    assert SECRET not in json.dumps(sent["body"])


def test_a_trailing_slash_or_v1_suffix_on_the_base_url_still_hits_chat_completions(provider):
    provider.replies += [(200, completion("a")), (200, completion("b"))]
    openai_chat_transport(provider.url + "/", "m")("p", "k")
    openai_chat_transport(provider.url + "/v1", "m")("p", "k")
    assert [r["path"] for r in provider.requests] == ["/chat/completions", "/v1/chat/completions"]


@pytest.mark.parametrize(
    "payload",
    [completion("", refusal="I can't help with that"), completion("partial", finish="content_filter")],
)
def test_a_provider_refusal_or_content_filter_is_reported_as_a_refusal(provider, payload):
    provider.replies.append((200, payload))
    assert openai_chat_transport(provider.url, "m")("p", "k").refusal


def test_missing_usage_gives_unknown_tokens_rather_than_zero(provider):
    payload = completion("x")
    del payload["usage"]
    provider.replies.append((200, payload))
    response = openai_chat_transport(provider.url, "m")("p", "k")
    assert response.tokens_in is None and response.tokens_out is None


@pytest.mark.parametrize(
    "status,payload",
    [
        (401, {"error": {"message": "bad key"}}),
        (500, {"error": "boom"}),
        (200, b"not json"),
        (200, {"choices": []}),
        (200, {"choices": [{"message": {"content": 5}}]}),
    ],
)
def test_http_errors_and_malformed_bodies_raise(provider, status, payload):
    provider.replies.append((status, payload))
    with pytest.raises(LLMTransportError):
        openai_chat_transport(provider.url, "m")("p", "k")


def test_through_the_live_client_a_401_becomes_a_transport_error_without_the_key(provider, monkeypatch):
    monkeypatch.setenv("MCPEVAL_LLM_API_KEY", SECRET)
    provider.replies.append((401, {"error": {"message": f"invalid key {SECRET}"}}))
    client = LiveLLMClient(model="m", transport=openai_chat_transport(provider.url, "m"))
    with pytest.raises(LLMTransportError) as exc:
        client.complete("p")
    assert SECRET not in str(exc.value) and exc.value.__cause__ is None


def test_an_unreachable_provider_is_a_transport_error(monkeypatch):
    monkeypatch.setenv("MCPEVAL_LLM_API_KEY", SECRET)
    client = LiveLLMClient(model="m", transport=openai_chat_transport("http://127.0.0.1:9", "m", timeout_s=2))
    with pytest.raises(LLMTransportError):
        client.complete("p")


@pytest.mark.parametrize(
    "url",
    ["ftp://api.example.com", "http://api.example.com", "api.deepseek.com", "https://", "file:///etc/passwd"],
)
def test_a_base_url_must_be_https_or_loopback_http(url):
    with pytest.raises(LLMConfigError):
        openai_chat_transport(url, "m")


@pytest.mark.parametrize("url", ["https://api.deepseek.com", "http://127.0.0.1:8080", "http://localhost:1/v1"])
def test_https_and_loopback_http_base_urls_are_accepted(url):
    openai_chat_transport(url, "m")


def test_an_empty_model_is_refused():
    with pytest.raises(LLMConfigError):
        openai_chat_transport("https://api.deepseek.com", "")
