# ruff: noqa: S101
"""Offline checks of MiniMax traffic at the proxy and HTTP client boundaries."""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from mitmproxy import http

from claw_vault.config import ProviderAdapterConfig, ProxyConfig
from claw_vault.proxy import provider_adapter
from claw_vault.proxy.interceptor import ClawVaultAddon

ROUTES = [
    ("api.minimax.io", "/v1/chat/completions"),
    ("api.minimaxi.com", "/v1/chat/completions"),
    ("api.minimax.io", "/anthropic/v1/messages"),
    ("api.minimaxi.com", "/anthropic/v1/messages"),
    ("api.minimax.io", "/v1/responses"),
]
MODELS = [None, "MiniMax-M3.1-Flash", "MiniMax-M3", "MiniMax-M2.7", "custom-saved-model"]


@pytest.mark.parametrize(("host", "path"), ROUTES)
@pytest.mark.parametrize("model", MODELS)
def test_proxy_preserves_serialized_minimax_request(monkeypatch, host, path, model):
    monkeypatch.setattr(
        "claw_vault.proxy.interceptor._get_agent_config",
        lambda agent_id: {"enabled": True, "guard_mode": "permissive", "auto_sanitize": False},
    )
    addon = ClawVaultAddon(intercept_hosts=ProxyConfig().intercept_hosts)
    payload = {
        "messages": [
            {
                "role": "assistant",
                "content": "Earlier answer",
                "reasoning_content": "Earlier thought",
            },
            {"role": "tool", "tool_call_id": "call_1", "content": "Earlier result"},
            {"role": "user", "content": [
                {"type": "text", "text": "Describe this scene"},
                {"type": "image_url", "image_url": {"url": "https://example.test/image.png"}},
                {"type": "video_url", "video_url": {"url": "https://example.test/video.mp4"}},
            ]},
        ],
        "stream": False,
        "tools": [{"type": "function", "function": {"name": "lookup", "parameters": {}}}],
    }
    if path.endswith("responses"):
        payload["input"] = payload.pop("messages")
        payload["reasoning"] = {"effort": "max"}
    elif "/anthropic/" in path:
        payload["thinking"] = {"type": "adaptive"}
        payload["output_config"] = {"effort": "max"}
    else:
        payload["reasoning_effort"] = "max"
    if model is not None:
        payload["model"] = model
    if model == "MiniMax-M3" and not path.endswith("responses"):
        payload["thinking"] = {"type": "disabled"}
        payload["service_tier"] = "priority"

    serialized = json.dumps(payload).encode()
    flow = SimpleNamespace(
        request=http.Request.make(
            "POST", f"https://{host}{path}", serialized, {"Content-Type": "application/json"}
        ),
        response=None,
    )
    addon.request(flow)

    assert flow.response is None
    assert flow.request.content == serialized
    assert addon._pending_requests[str(id(flow))]["model"] == (model or "MiniMax-M3.1-Flash")

    captured = []

    def upstream(request):
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(upstream)) as client:
        client.post(flow.request.pretty_url, content=flow.request.content)
    assert len(captured) == 1
    assert str(captured[0].url) == f"https://{host}{path}"
    assert captured[0].content == serialized


@pytest.mark.parametrize("host", ["api.minimax.io", "api.minimaxi.com"])
@pytest.mark.parametrize("stream", [False, True])
@pytest.mark.parametrize(
    "model", ["MiniMax-M3.1-Flash", "MiniMax-M3", "MiniMax-M2.7", "custom-saved"]
)
def test_adapter_preserves_minimax_payload_at_http_transport(monkeypatch, host, stream, model):
    captured = []

    def upstream(request):
        captured.append(request)
        if stream:
            return httpx.Response(
                200, content=b'data: {"choices":[{"delta":{"content":"Hello"}}]}\n\n'
                b'data: [DONE]\n\n', headers={"Content-Type": "text/event-stream"},
            )
        return httpx.Response(200, json={"choices": [{"message": {"content": "Hello"}}]})

    async_client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient",
        lambda **kwargs: async_client(transport=httpx.MockTransport(upstream), **kwargs),
    )
    monkeypatch.setattr(
        provider_adapter, "_config",
        ProviderAdapterConfig(upstream_base_url=f"https://{host}/v1"),
    )
    monkeypatch.setattr(
        provider_adapter, "_get_agent_config",
        lambda: {"enabled": True, "guard_mode": "permissive", "auto_sanitize": False},
    )
    monkeypatch.setattr(provider_adapter, "_record_adapter_event", lambda *args: None)
    app = FastAPI()
    app.include_router(provider_adapter.router)
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": "Hello"}],
        "reasoning_effort": "max",
        "stream": stream,
    }
    with TestClient(app) as client:
        response = client.post("/v1/chat/completions", json=payload)
    assert response.status_code == 200
    assert "Hello" in response.text
    assert len(captured) == 1
    assert str(captured[0].url) == f"https://{host}/v1/chat/completions"
    assert json.loads(captured[0].content) == payload


def test_custom_interception_hosts_are_preserved():
    assert ProxyConfig(intercept_hosts=["custom.test"]).intercept_hosts == ["custom.test"]
    assert ClawVaultAddon(intercept_hosts=["custom.test"]).intercept_hosts == ["custom.test"]
