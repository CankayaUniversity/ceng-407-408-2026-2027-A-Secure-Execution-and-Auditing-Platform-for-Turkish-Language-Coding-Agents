"""keygen writes one shared secret for /test-manifest: the Gateway's copy is private, the Executor's is a copy."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _script():
    spec = importlib.util.spec_from_file_location("run_demo_script", ROOT / "scripts/run_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_init_keys_writes_a_matching_executor_key_once(tmp_path):
    issuer, verifier, agent = tmp_path / "issuer", tmp_path / "verifier", tmp_path / "agent"
    for folder in (issuer, verifier, agent):
        folder.mkdir()
    module = _script()
    module.init_keys(issuer, verifier, agent)
    first = (issuer / "executor_key").read_bytes()
    assert len(first) == 64 and (verifier / "executor_key").read_bytes() == first
    assert (issuer / "executor_key").stat().st_mode & 0o077 == 0            # private to its owner
    module.init_keys(issuer, verifier, agent)
    assert (issuer / "executor_key").read_bytes() == first                   # stable on restart
    (verifier / "executor_key").write_bytes(b"stale")
    module.init_keys(issuer, verifier, agent)
    assert (verifier / "executor_key").read_bytes() == first                 # the copy follows the original
    assert not (agent / "executor_key").exists()                             # the Agent never gets it
