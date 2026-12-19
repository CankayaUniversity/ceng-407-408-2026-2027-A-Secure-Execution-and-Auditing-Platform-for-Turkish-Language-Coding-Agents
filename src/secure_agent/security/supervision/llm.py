"""Provider boundary and strict JSON handling for the v2 Supervisor judges."""

from __future__ import annotations

import json
from typing import Protocol, TypeVar

from pydantic import BaseModel

from secure_agent.security.supervisor import (
    MAX_INPUT_BYTES,
    _reject_constant,
    _unique_object,
)

MAX_JUDGE_INPUT_BYTES = MAX_INPUT_BYTES * 2  # 128 KiB of JSON for code review
MAX_JUDGE_RESPONSE_BYTES = 16_384

T = TypeVar("T", bound=BaseModel)


class SchemaLLMClient(Protocol):
    """Same idea as SupervisorLLMClient, plus the response schema of this call."""

    def complete(self, *, system_prompt: str, user_prompt: str,
                 response_schema: dict) -> str:
        """Return raw JSON text, or raise on refusal / transport failure."""
        ...


def response_schema_for(model: type[BaseModel]) -> dict:
    """JSON schema without $ref/$defs/title, accepted by Gemini and OpenAI alike."""
    schema = model.model_json_schema()
    defs = schema.pop("$defs", {})

    def resolve(node):
        if isinstance(node, dict):
            if "$ref" in node:
                name = node["$ref"].rsplit("/", 1)[-1]
                return resolve(defs[name])
            return {key: resolve(value) for key, value in node.items() if key != "title"}
        if isinstance(node, list):
            return [resolve(item) for item in node]
        return node

    return resolve(schema)


def parse_json_model(raw: object, model: type[T]) -> T:
    """Parse ONE complete JSON object; never repair or extract partial JSON.

    Raises ValueError / ValidationError (a ValueError subclass) on any problem.
    """
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_JUDGE_RESPONSE_BYTES:
        raise ValueError("LLM response has an invalid type or size.")
    payload = json.loads(
        raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant,
    )
    return model.model_validate(payload)


def dump_payload(payload: dict) -> str:
    """Serialize untrusted data as JSON data, never interpolated into rules."""
    return json.dumps(payload, ensure_ascii=False, allow_nan=False)
