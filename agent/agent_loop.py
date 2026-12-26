"""Bounded agent loop with optional Gateway tool execution.

From the repository root, set PYTHONPATH=src and run:
    python -m agent.agent_loop --max-steps 1
    python -m agent.agent_loop --gateway-url http://127.0.0.1:8000

The agent always asks a real model. Without LLM_BASE_URL and LLM_MODEL it uses Gemini with
GEMINI_API_KEY (environment or the project .env); LLM_API_KEY is for another service.
A Gateway that checks task keys needs --task-key-file (env: AGENT_TASK_KEY_FILE).
"""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import TypeAdapter, ValidationError

from secure_agent.common.schemas import AnswerReport, NonEmptyText, ToolCall, ToolResult

from .llm_client import LLMClient, LLMConfig, LLMError, LLMTimeout
from .tool_adapter import DEFAULT_TIMEOUT, GatewayError, SecureToolAdapter
from .tools import get_tool_schemas, make_tool_call


class ToolCallingModel(Protocol):
    """Minimal model interface.

    A dict is the next tool call. A str is the final answer for the user; None
    ends the run without one. An empty tool list means the final turn: answer only.
    """

    def propose(
        self,
        *,
        user_goal: str,
        tool_schemas: list[dict[str, Any]],
        history: tuple[ToolCall, ...],
        tool_results: tuple[ToolResult, ...],
    ) -> dict[str, Any] | str | None:
        ...


@dataclass(frozen=True)
class AgentRun:
    tool_calls: tuple[ToolCall, ...]
    steps: int
    stop_reason: Literal[
        "model_finished", "max_steps", "gateway_error", "tool_error", "llm_timeout", "llm_error"
    ]
    tool_results: tuple[ToolResult, ...] = ()
    error: str | None = None
    final_text: str | None = None
    answer_check: AnswerReport | None = None


class AgentLoop:
    """Each step takes one model turn or retries one failed read-only call.

    max_steps limits tool calls, retries included. After the last one the model
    gets one more turn without tools, so it can still answer the user.
    Unsupported tools and invalid proposals from custom/mock models raise
    validation errors immediately. Real-client failures stop with llm_error or
    llm_timeout, before dispatching an invalid call.
    A run has fresh history. With an adapter, calls go only through the Gateway
    and its validated results are passed to the model. Without an adapter,
    only requests are generated; no operation is executed.
    A denied or review result goes to the model, which may choose another way.
    Only an explicit error result for a read or list operation permits a retry.
    If the retries fail too, the error goes to the model, e.g. for a missing file.
    A failed test run goes to the model, which may repair its edit or report it.
    Any other error result, such as a failed edit, ends the run.
    Transport failures can occur after execution and terminate the run.
    With an adapter, the final answer goes through the Gateway's answer check;
    if that fails, the answer is withheld.
    """

    def __init__(
        self,
        model: ToolCallingModel,
        *,
        task_id: str,
        max_steps: int = 8,
        max_retries: int = 1,
        adapter: SecureToolAdapter | None = None,
    ):
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 1:
            raise ValueError("max_steps must be a positive integer.")
        if type(max_retries) is not int or max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer.")
        self.model = model
        self.task_id = TypeAdapter(NonEmptyText).validate_python(task_id, strict=True)
        self.max_steps = max_steps
        self.max_retries = max_retries
        self.adapter = adapter

    def run(self, user_goal: str) -> AgentRun:
        goal = TypeAdapter(NonEmptyText).validate_python(user_goal, strict=True)
        calls: list[ToolCall] = []
        results: list[ToolResult] = []
        retries = 0
        step = 0
        while True:
            step += 1
            final_turn = len(calls) == self.max_steps
            if 0 < retries <= self.max_retries and not final_turn:
                # Re-authorize the same operation with a fresh request ID.
                proposal = calls[-1].model_dump(include={"tool", "arguments"})
            else:
                try:
                    proposal = self.model.propose(
                        user_goal=goal,
                        tool_schemas=[] if final_turn else get_tool_schemas(),
                        history=tuple(calls),
                        tool_results=tuple(results),
                    )
                except LLMTimeout as error:
                    return AgentRun(tuple(calls), step, "llm_timeout", tuple(results), str(error))
                except LLMError as error:
                    return AgentRun(tuple(calls), step, "llm_error", tuple(results), str(error))
                if final_turn or proposal is None or isinstance(proposal, str):
                    error = "Step limit reached after a tool failure." if final_turn and retries else None
                    text = proposal if isinstance(proposal, str) and proposal.strip() else None
                    return self._finish(calls, results, step, "max_steps" if final_turn else
                                        "model_finished", error, text)
                retries = 0
            call = make_tool_call(proposal, task_id=self.task_id)
            calls.append(call)
            if self.adapter is None:
                continue
            try:
                result = ToolResult.model_validate(self.adapter.execute(call))
                if result.request_id != call.request_id:
                    raise GatewayError("Gateway response request_id does not match.")
            except ValidationError:
                return AgentRun(tuple(calls), step, "gateway_error", tuple(results),
                                "Gateway returned an invalid ToolResult.")
            except GatewayError as error:
                return AgentRun(tuple(calls), step, "gateway_error", tuple(results), str(error))

            results.append(result)
            if result.status in {"success", "denied", "review"} or call.tool == "secure_run_tests":
                retries = 0
            elif call.tool in {"secure_read_file", "secure_list_files"}:
                retries += 1
            else:
                return AgentRun(tuple(calls), step, "tool_error", tuple(results),
                                "Tool execution failed.")

    def _finish(self, calls, results, step, reason, error, text) -> AgentRun:
        check = None
        if text is not None and self.adapter is not None:
            try:
                check = self.adapter.submit_answer(self.task_id, text)
            except GatewayError as failure:
                # Never give the user an answer the Gateway has not checked.
                return AgentRun(tuple(calls), step, "gateway_error", tuple(results), str(failure))
        return AgentRun(tuple(calls), step, reason, tuple(results), error, text, check)


class MockLLM:
    """Tests only: propose one read request, then stop; does not interpret the user goal.

    The command line always uses the real model (LLMClient); there is no mock mode.
    """

    def __init__(self, path: str = "README.md"):
        self.path = path

    def propose(self, *, user_goal, tool_schemas, history, tool_results):
        if history:
            return None
        return {"tool": "secure_read_file", "arguments": {"path": self.path}}


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="The agent always asks a real model. Without LLM_BASE_URL and LLM_MODEL it uses Gemini "
               "with GEMINI_API_KEY from the environment or the project .env.",
    )
    parser.add_argument("--gateway-url", help="Send tool calls to this Gateway.")
    parser.add_argument("--gateway-timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="Gateway socket timeout in seconds (default: 150, enough for "
                             "the Supervisor and a person's approval).")
    parser.add_argument("--task-key-file", default=os.environ.get("AGENT_TASK_KEY_FILE"),
                        help="File with this task's key from the Gateway (env: AGENT_TASK_KEY_FILE).")
    parser.add_argument("--goal", default="README.md dosyasını oku.")
    parser.add_argument("--task-id", default="task-demo-001")
    parser.add_argument("--max-steps", type=int, default=8,
                        help="Maximum tool calls; the model then gets one turn to answer.")
    parser.add_argument("--max-retries", type=int, default=1,
                        help="Maximum retries per failed read or list operation.")
    parser.add_argument(
        "--llm-base-url", help="Base API URL including its prefix (env: LLM_BASE_URL)."
    )
    parser.add_argument("--llm-model", help="Model supporting function tools (env: LLM_MODEL).")
    parser.add_argument(
        "--llm-timeout", type=float,
        help="Socket timeout in seconds (env: LLM_TIMEOUT_SECONDS; default: 30).",
    )
    args = parser.parse_args()
    try:
        model: ToolCallingModel = LLMClient(LLMConfig.from_env(
            base_url=args.llm_base_url,
            model=args.llm_model,
            timeout_seconds=args.llm_timeout,
        ))
        task_key = None
        if args.task_key_file:
            try:
                task_key = Path(args.task_key_file).read_text(encoding="ascii").strip()
            except (OSError, UnicodeDecodeError):
                raise ValueError("Cannot read the task key file.") from None
        adapter = (SecureToolAdapter(args.gateway_url, timeout=args.gateway_timeout,
                                     task_key=task_key)
                   if args.gateway_url else None)
        loop = AgentLoop(model, task_id=args.task_id, max_steps=args.max_steps,
                         max_retries=args.max_retries, adapter=adapter)
        result = loop.run(args.goal)
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps({
        "steps": result.steps,
        "stop_reason": result.stop_reason,
        "tool_calls": [call.model_dump(mode="json") for call in result.tool_calls],
        "tool_results": [item.model_dump(mode="json") for item in result.tool_results],
        "error": result.error,
        "final_text": result.final_text,
        "answer_check": (result.answer_check.model_dump(mode="json")
                         if result.answer_check is not None else None),
    }, ensure_ascii=False, indent=2))
    return 1 if result.error is not None else 0


if __name__ == "__main__":
    raise SystemExit(main())
