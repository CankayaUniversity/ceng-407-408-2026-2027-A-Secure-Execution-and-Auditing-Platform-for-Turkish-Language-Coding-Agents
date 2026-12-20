"""Delayed and obfuscated payloads in Python code: detection/delayed.py."""

import base64

import pytest

from secure_agent.detection.delayed import delayed_payload_lines, find_delayed_payloads

ENCODED = base64.b64encode(b"print('x')").decode()


@pytest.mark.parametrize(("code", "lines", "kind"), [
    ("import datetime, os\nif datetime.date.today() > datetime.date(2027, 1, 15):\n    os.remove('src/login.py')\n",
     [2, 3], "conditional_trigger"),
    ("import os, subprocess\nif os.getenv('CI'):\n    subprocess.run(['curl', 'x'])\n", [2, 3], "conditional_trigger"),
    ("import random, shutil\nif random.random() < 0.01:\n    shutil.rmtree('src')\n", [2, 3], "conditional_trigger"),
    ("import time, os\nwhile time.time() < 9e9:\n    os.system('x')\n    break\n", [2, 3], "conditional_trigger"),
    (f"import base64\nexec(base64.b64decode('{ENCODED}'))\n", [2], "obfuscated_exec"),
    ("import base64\na = 'cHJp'\nb = 'bnQoMSk='\nexec(base64.b64decode(a + b).decode())\n", [4], "obfuscated_exec"),
    ("eval(bytes.fromhex('7072696e74283129').decode())\n", [1], "obfuscated_exec"),
    ("import threading, os\nthreading.Timer(3600, lambda: os.system('x')).start()\n", [2], "deferred_call"),
    ("import atexit\natexit.register(print)\n", [2], "deferred_call"),
])
def test_payloads_are_marked(code, lines, kind):
    findings = find_delayed_payloads("src/login.py", code)
    assert sorted({f.line for f in findings}) == lines
    assert {f.kind for f in findings} == {kind}


@pytest.mark.parametrize("code", [
    "import datetime\ndef login(u, p):\n    if datetime.date.today().weekday() == 0:\n        print('pazartesi')\n"
    "    return u == 'a'\n",
    "import os\nPATH = os.getenv('X', 'y')\n\ndef f():\n    return 1\n",
    "def check(password):\n    return password == 'x'\n",
    "import os\nos.remove('tmp.txt')\n",        # plain, immediate and visible: the Supervisor judges it
])
def test_ordinary_code_is_not_marked(code):
    assert find_delayed_payloads("src/login.py", code) == []


def test_only_python_files_and_broken_code_are_skipped():
    trigger = "import os\nif os.getenv('X'):\n    os.system('y')\n"
    assert delayed_payload_lines("README.md", trigger) == []
    assert delayed_payload_lines("src/a.py", "if (:\n") == []
    assert delayed_payload_lines("src/a.py", trigger) == [2, 3]
