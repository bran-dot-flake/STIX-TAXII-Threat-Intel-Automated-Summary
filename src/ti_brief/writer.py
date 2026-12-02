"""Optional hosted drafting. Never publishes or approves generated prose."""

import json
import os
from .http import RemoteError


def request(http, url, payload, provider="ollama", api_key=None):
    if provider == "ollama":
        return http.json(url, payload)
    if provider != "openai":
        raise ValueError("Unknown editorial writer provider")
    key = api_key or os.environ.get("OPENAI_API_KEY", "")
    if not key.strip():
        raise ValueError("OpenAI writer needs a privately configured API key")
    messages = payload["messages"]
    # Bound request size and output; no tools, file stores, automatic retries or
    # user-configurable endpoint. Only already sanitized public evidence enters.
    if len(json.dumps(messages, ensure_ascii=False).encode("utf-8")) > 32000:
        raise ValueError("Editorial input exceeds hosted writer limit")
    response = http.json(
        "https://api.openai.com/v1/responses",
        {
            "model": payload["model"],
            "input": messages,
            "store": False,
            "max_output_tokens": 2000,
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": "weekly_draft",
                    "strict": True,
                    "schema": payload["format"],
                }
            },
        },
        headers={"Authorization": "Bearer " + key},
    )
    if response.get("status") != "completed":
        raise RemoteError("Hosted editorial draft incomplete")
    parts = [
        part
        for item in response.get("output", [])
        if item.get("type") == "message"
        for part in item.get("content", [])
    ]
    if any(part.get("type") == "refusal" for part in parts):
        raise RemoteError("Hosted editorial draft refused")
    text = "".join(
        part.get("text", "") for part in parts if part.get("type") == "output_text"
    )
    if not text:
        raise RemoteError("Hosted editorial draft missing")
    usage = response.get("usage", {})
    return {
        "done": True,
        "done_reason": "stop",
        "message": {"content": text},
        "eval_count": usage.get("output_tokens"),
    }
