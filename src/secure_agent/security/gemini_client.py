"""Gemini adapter for the existing Supervisor protocol; no tools are exposed."""

import math
import os
from pathlib import Path
import re
import time

import httpx
from dotenv import dotenv_values

from secure_agent.security.supervisor import MAX_RESPONSE_BYTES, VERDICT_SCHEMA

DEFAULT_MODEL = "gemini-3.1-flash-lite"


class GeminiClient:
    def __init__(self, *, model: str = DEFAULT_MODEL, env_file: str | Path | None = None,
                 timeout: float = 30.0, retry_delay: float = 0.5, thinking_level: str | None = None):
        if not isinstance(model, str) or not re.fullmatch(r"gemini-[a-zA-Z0-9._-]+", model):
            raise ValueError("An explicit Gemini model ID is required.")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a finite positive number.")
        path = Path(env_file) if env_file is not None else Path(__file__).resolve().parents[3] / ".env"
        key = os.getenv("GEMINI_API_KEY") or dotenv_values(path).get("GEMINI_API_KEY")
        if not key or not key.strip():
            raise ValueError("Set GEMINI_API_KEY in the project .env file.")
        if isinstance(retry_delay, bool) or not isinstance(retry_delay, (int, float)) \
                or not math.isfinite(retry_delay) or not 0 <= retry_delay <= 10:
            raise ValueError("retry_delay must be between 0 and 10 seconds.")
        if thinking_level not in (None, "minimal", "low", "medium", "high"):
            raise ValueError("thinking_level must be minimal, low, medium or high.")
        self._thinking_level = thinking_level      # None: the model's own default
        self._retry_delay = float(retry_delay)
        self._model = model
        self._client = httpx.Client(timeout=timeout, headers={"x-goog-api-key": key.strip()})

    def complete(self, *, system_prompt: str, user_prompt: str, schema: dict | None = None) -> str:
        """One structured request; one retry only for 429 / 5xx / transport errors.

        Every other failure, a blocked prompt or an incomplete answer raises a generic ValueError,
        which the Supervisor turns into UNCERTAIN (fail-closed).
        """
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self._model}:generateContent"
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseJsonSchema": schema or VERDICT_SCHEMA,
                # Thought tokens count against this limit, so a thinking model gets more room.
                "maxOutputTokens": 2048 if self._thinking_level is None else 16384,
            },
        }
        if self._thinking_level is not None:
            body["generationConfig"]["thinkingConfig"] = {"thinkingLevel": self._thinking_level}
        try:
            response = None
            for attempt in range(2):
                try:
                    response = self._client.post(url, json=body)
                except httpx.TransportError:
                    if attempt == 1:
                        raise
                    time.sleep(self._retry_delay)
                    continue
                if response.status_code in (429, 500, 502, 503, 504) and attempt == 0:
                    time.sleep(self._retry_delay)
                    continue
                break
            if response is None or response.status_code != 200:
                raise ValueError("Gemini request failed.")
            if len(response.content) > 65_536:
                raise ValueError("Gemini response is too large.")
            data = response.json()
            if (data.get("promptFeedback") or {}).get("blockReason"):
                raise ValueError("Gemini blocked the prompt.")
            candidates = data.get("candidates", [])
            if len(candidates) != 1 or candidates[0].get("finishReason") != "STOP":
                raise ValueError("Gemini response did not complete.")
            parts = candidates[0]["content"]["parts"]
            text = "".join(part["text"] for part in parts if not part.get("thought"))
            if not text.strip() or len(text.encode("utf-8")) > MAX_RESPONSE_BYTES:
                raise ValueError("Gemini returned invalid text.")
            return text
        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
            # Avoid exposing credentials, provider bodies, or untrusted text in errors.
            raise ValueError("Gemini Supervisor request failed or returned an incomplete response.") from None

    def close(self) -> None:
        self._client.close()
