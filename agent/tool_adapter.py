"""Send secure tool calls to the Gateway without accessing local files."""

from http.client import HTTPException
import json
import math
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, build_opener

from pydantic import ValidationError

from secure_agent.common.schemas import (
    DEFAULT_MAX_OUTPUT_BYTES, AnswerReport, FinalAnswer, ReadFileToolCall, ToolCall, ToolResult,
    parse_tool_call,
)
from secure_agent.provenance.models import ExposureReceipt

from .http_transport import RejectRedirects


# Allow JSON escaping (up to six wire bytes per output byte) and metadata.
MAX_RESPONSE_BYTES = 256 * 1024
# The Gateway may ask the Supervisor (30 s) and then a person (120 s) before it answers.
DEFAULT_TIMEOUT = 150.0
# A refusal reason is a short code such as POLICY_DENY.
MAX_REASON_BYTES = 4096
# A wrong task key is a setup error, not a decision the model can work around.
TASK_KEY_INVALID = "TASK_KEY_INVALID"


class GatewayError(RuntimeError):
    """A Gateway request failed or returned an invalid response."""

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


def _refusal_reason(error: HTTPError) -> str:
    """Read the Gateway's reason code from a 403 body, if it is a short line."""
    try:
        detail = json.loads(error.read(MAX_REASON_BYTES)).get("detail")
    except (OSError, HTTPException, ValueError, AttributeError):
        detail = None
    if isinstance(detail, str) and 0 < len(detail) <= 200 and detail.isprintable():
        return detail
    return "no reason given"


class SecureToolAdapter:
    """POST the shared ToolCall contract; expect a matching ToolResult.

    A 403 becomes a "denied" result, so the model learns why and can choose
    another way. Other HTTP errors, including the current Gateway's 501, are failures.
    Requests are not retried: a timed-out edit may already have executed.
    Every successful read is acknowledged, so the Gateway's graph knows what the
    Agent has seen. The task key is sent in a header and never reaches the model.
    """

    def __init__(self, base_url: str = "http://127.0.0.1:8000", *,
                 timeout: float = DEFAULT_TIMEOUT, task_key: str | None = None):
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be positive and finite.")
        if task_key is not None and (not task_key or any(not 33 <= ord(c) <= 126 for c in task_key)):
            raise ValueError("The task key must contain printable ASCII without spaces.")
        try:
            url = urlsplit(base_url)
            valid = (url.scheme in {"http", "https"} and url.hostname and
                     url.username is None and url.password is None and
                     not url.query and not url.fragment and url.port != 0 and
                     not any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in base_url))
        except ValueError:
            valid = False
        if not valid:
            raise ValueError("Invalid Gateway HTTP(S) base URL.")
        self._opener = build_opener(RejectRedirects())
        self._base = base_url.rstrip("/")
        self.url = self._base + "/tools/execute"
        self.timeout = timeout
        self.exposure_url = self._base + "/tools/exposure"
        self._headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if task_key is not None:
            self._headers["X-Task-Key"] = task_key

    def execute(self, call: ToolCall) -> ToolResult:
        call = parse_tool_call(call)
        request = Request(
            self.url,
            data=call.model_dump_json().encode("utf-8"),
            headers=self._headers,
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                if response.status != 200:
                    raise GatewayError(f"Gateway returned HTTP {response.status}.",
                                       status_code=response.status)
                expected_size = response.length
                body = response.read(MAX_RESPONSE_BYTES + 1)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise GatewayError("Gateway response exceeds the byte limit.")
                if expected_size is not None and len(body) != expected_size:
                    raise GatewayError("Gateway returned an incomplete HTTP response.")
        except HTTPError as error:
            with error:
                reason = _refusal_reason(error) if error.code == 403 else None
            if reason is not None and reason != TASK_KEY_INVALID:
                return ToolResult(
                    request_id=call.request_id, status="denied",
                    output=f"The Gateway refused this request ({reason}). It did not run.",
                    source_id="gateway-refusal", trust_level="untrusted",
                )
            raise GatewayError(
                f"Gateway returned HTTP {error.code}.", status_code=error.code
            ) from error
        except TimeoutError as error:
            raise GatewayError("Gateway request timed out.") from error
        except URLError as error:
            if isinstance(error.reason, TimeoutError):
                raise GatewayError("Gateway request timed out.") from error
            raise GatewayError("Gateway connection failed.") from error
        except (OSError, HTTPException) as error:
            raise GatewayError("Gateway connection failed.") from error

        try:
            result = ToolResult.model_validate_json(body)
        except ValidationError as error:
            raise GatewayError("Gateway returned an invalid ToolResult.") from error
        if result.request_id != call.request_id:
            raise GatewayError("Gateway response request_id does not match.")
        if len(result.output.encode("utf-8")) > DEFAULT_MAX_OUTPUT_BYTES:
            raise GatewayError("Gateway tool output exceeds the protection limit.")
        if isinstance(call, ReadFileToolCall) and result.status == "success":
            receipt = ExposureReceipt(request_id=call.request_id, task_id=call.task_id,
                                      source_id=result.source_id)
            acknowledgement = Request(self.exposure_url, data=receipt.model_dump_json().encode("utf-8"),
                                      headers=self._headers, method="POST")
            try:
                with self._opener.open(acknowledgement, timeout=self.timeout) as response:
                    if response.status != 204:
                        raise GatewayError("Exposure acknowledgement failed.")
            except HTTPError as error:
                error.close()
                raise GatewayError("Exposure acknowledgement failed.") from error
            except (OSError, HTTPException) as error:
                raise GatewayError("Exposure acknowledgement failed.") from error
        return result

    def submit_answer(self, task_id: str, text: str) -> AnswerReport:
        """Send the final answer; the Gateway returns it with its own record of the task."""
        request = Request(
            f"{self._base}/tasks/{quote(task_id, safe='')}/answer",
            data=FinalAnswer(text=text).model_dump_json().encode("utf-8"),
            headers=self._headers,
            method="POST",
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                status = response.status
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except HTTPError as error:
            error.close()
            raise GatewayError(f"Answer check returned HTTP {error.code}.",
                               status_code=error.code) from error
        except (OSError, HTTPException) as error:
            raise GatewayError("Answer check failed.") from error
        if status != 200 or len(body) > MAX_RESPONSE_BYTES:
            raise GatewayError("Answer check failed.")
        try:
            report = AnswerReport.model_validate_json(body)
        except ValidationError as error:
            raise GatewayError("Gateway returned an invalid answer report.") from error
        if report.answer != text:
            raise GatewayError("Answer report does not match the answer.")
        return report
