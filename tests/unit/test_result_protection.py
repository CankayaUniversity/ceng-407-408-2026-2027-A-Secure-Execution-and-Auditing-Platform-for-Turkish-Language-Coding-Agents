"""Security checks for protected tool results."""

import pytest

from secure_agent.common.schemas import ToolResult
from secure_agent.security.result_protection import (
    REDACTED,
    TRUNCATION_MARKER,
    configured_secrets,
    protect_tool_result,
)


def make_result(output):
    return ToolResult(
        request_id="req-protection",
        status="success",
        output=output,
        source_id="source-backend-001",
        trust_level="untrusted",
    )


def test_clean_output_and_source_metadata_are_preserved():
    original = make_result("README: Türkçe açıklama.")
    protected = protect_tool_result(original)

    assert protected == original
    assert protected is not original
    assert protected.source_id == "source-backend-001"
    assert protected.request_id == "req-protection"
    assert protected.trust_level == "untrusted"


@pytest.mark.parametrize("text,secret", [
    ("API_KEY=demo-secret-123", "demo-secret-123"),
    ("DB_PASSWORD=two unquoted words", "two unquoted words"),
    ("export ACCESS_TOKEN=demo-token-123", "demo-token-123"),
    (
        '{"password": "two secret words", "ok": true}',
        "two secret words",
    ),
    ("client_secret='secret with spaces'", "secret with spaces"),
    ("Authorization: Bearer demo.token-123", "demo.token-123"),
    ("Authorization: Basic ZGVtbzpzZWNyZXQ=", "ZGVtbzpzZWNyZXQ="),
    (
        "-----BEGIN PRIVATE KEY-----\n"
        "DEMO_KEY_BODY\n"
        "-----END PRIVATE KEY-----",
        "DEMO_KEY_BODY",
    ),
    (
        "-----BEGIN RSA PRIVATE KEY-----\nUNFINISHED_BODY",
        "UNFINISHED_BODY",
    ),
])
def test_common_credentials_are_redacted(text, secret):
    original = make_result(text)
    protected = protect_tool_result(original)

    assert secret not in protected.output
    assert REDACTED in protected.output
    assert original.output == text


def test_known_literal_is_redacted_without_a_field_name():
    protected = protect_tool_result(
        make_result("Credential appears here: example-literal-credential."),
        known_secrets=("example-literal-credential",),
    )

    assert "example-literal-credential" not in protected.output
    assert REDACTED in protected.output


def test_utf8_limit_includes_marker_and_preserves_valid_text():
    protected = protect_tool_result(
        make_result("ğ" * 100),
        max_output_bytes=17,
    )

    assert len(protected.output.encode("utf-8")) <= 17
    assert protected.output.endswith(TRUNCATION_MARKER)
    assert "\ufffd" not in protected.output


def test_secret_is_redacted_before_output_is_cut():
    secret = "sensitive-credential-value-123"

    protected = protect_tool_result(
        make_result("x" * 20 + "\nAPI_KEY=" + secret),
        max_output_bytes=48,
    )

    assert secret[:10] not in protected.output
    assert REDACTED in protected.output


@pytest.mark.parametrize("limit", [True, 0, -1, 5, 32.5, "32"])
def test_invalid_output_limits_are_rejected(limit):
    with pytest.raises(ValueError):
        protect_tool_result(
            make_result("README"),
            max_output_bytes=limit,
        )


@pytest.mark.parametrize("secrets", ["secret", ("",), (123,)])
def test_invalid_known_secret_configuration_is_rejected(secrets):
    with pytest.raises(ValueError):
        protect_tool_result(
            make_result("README"),
            known_secrets=secrets,
        )


def test_protection_emits_no_output_or_logs(caplog, capsys):
    secret = "must-not-be-logged"

    protected = protect_tool_result(
        make_result("API_KEY=" + secret),
    )

    captured = capsys.readouterr()

    assert captured.out == captured.err == ""
    assert caplog.records == []
    assert secret not in protected.output

@pytest.mark.parametrize("text", [
    "def login(username: str, password: str) -> bool:\n    return True\n",
    "return username == DEMO_USERNAME and password == DEMO_PASSWORD\n",
    "if token != expected:\n    return False\n",
    ])
def test_python_annotations_and_comparisons_are_preserved(text):
    protected = protect_tool_result(make_result(text))

    assert protected.output == text

@pytest.mark.parametrize("text,secret", [
    ('client = OpenAI("sk-proj-abcdefghij1234567890")', "sk-proj-abcdefghij"),
    ("git clone https://ghp_abcdefghij1234567890abcdefghij123456@github.com/x/y", "ghp_abcdefghij"),
    ("AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'", "AKIAIOSFODNN7EXAMPLE"),
    ("cookie: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123def456", "eyJzdWIiOiIxIn0"),
    ("DATABASE_URL=postgres://admin:hunter2@db/x", "hunter2"),
    ('sifre = "hunter2"', "hunter2"),
    ('parola: "hunter2"', "hunter2"),
    ('password = str("hunter2")', "hunter2"),
])
def test_keys_without_a_usual_field_name_are_redacted(text, secret):
    assert secret not in protect_tool_result(make_result(text)).output


@pytest.mark.parametrize("text", [
    "token = get_token(user)\n",
    "def f(password=None, max_tokens=100):\n",
    "        self.password = password\n",
    "tokenizer = AutoTokenizer.from_pretrained(name)\n",
    'API_KEY = os.environ["API_KEY"]\n',
    "secret = os.getenv('SECRET')\n",
])
def test_code_that_only_names_a_secret_is_preserved(text):
    assert protect_tool_result(make_result(text)).output == text


@pytest.mark.parametrize("text,secret", [
    ('gizli_anahtar = "hunter2"', "hunter2"),
    ("token: abc123xyz", "abc123xyz"),
    ("db:\n  db_password: hunter2  # local\n", "hunter2"),
    ("the password is hunter2.", "hunter2"),
    ("Veritabanı şifresi: Gizli123!", "Gizli123!"),
])
def test_yaml_and_sentences_are_redacted(text, secret):
    assert secret not in protect_tool_result(make_result(text)).output


@pytest.mark.parametrize("text", [
    "    password: str\n",
    "    token: SecretStr\n",
    "  password: string;\n",
    "password: ${DB_PASSWORD}\n",
    "The password is required.\n",
    "secret: settings.secret\n",
    "password = get_password()\n",
    "def login(username, password=None):\n",
])
def test_types_references_and_plain_words_are_preserved(text):
    assert protect_tool_result(make_result(text)).output == text


def test_keys_the_process_knows_are_found(monkeypatch):
    monkeypatch.setenv("DEMO_API_KEY", "synthetic-key-9931")
    monkeypatch.setenv("DEMO_USERNAME", "synthetic-user-9931")
    assert "synthetic-key-9931" in configured_secrets()
    assert "synthetic-user-9931" not in configured_secrets()
