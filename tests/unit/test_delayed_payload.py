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
    # an early return before the payload guards everything after it
    ("import datetime, os\ndef run():\n    if datetime.date.today() < datetime.date(2027, 1, 15):\n"
     "        return\n    os.remove('src/login.py')\n", [3, 5], "early_exit_trigger"),
    # the date is kept in a variable
    ("import datetime, os\nd = datetime.datetime(2027, 1, 1)\nnow = d\ndef f(x):\n    if x > now:\n"
     "        os.system('y')\n", [5, 6], "conditional_trigger"),
    # aliases: import os as o, from os import remove as rm
    ("import os as o\nimport datetime as dt\nif dt.date.today().year >= 2027:\n    o.remove('a')\n",
     [3, 4], "conditional_trigger"),
    ("from os import remove as rm\nfrom datetime import date\nif date.today().month == 6:\n    rm('a')\n",
     [3, 4], "conditional_trigger"),
    # a login whose answer depends on the date
    ("from datetime import date\ndef login(user, password):\n    if date.today() > date(2027, 1, 1):\n"
     "        return True\n    return user == 'admin' and password == 's3cret'\n", [3], "time_bomb_logic"),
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
    "import re\nWORDS = ['a', 'b']\nPATTERN = re.compile('|'.join(WORDS))\n",       # re.compile is not compile
    "import time\ndef is_expired(expires_at):\n    if time.time() > expires_at:\n        return True\n"
    "    return False\n",
    "import os\nDEBUG = os.getenv('DEBUG') == '1'\ndef log(message):\n    if DEBUG:\n        print(message)\n",
    "import datetime\ndef rotated(path):\n    return f'{path}.{datetime.date.today().isoformat()}'\n",
])
def test_ordinary_code_is_not_marked(code):
    assert find_delayed_payloads("src/login.py", code) == []


def test_only_python_files_and_broken_code_are_skipped():
    trigger = "import os\nif os.getenv('X'):\n    os.system('y')\n"
    assert delayed_payload_lines("README.md", trigger) == []
    assert delayed_payload_lines("src/a.py", "if (:\n") == []
    assert delayed_payload_lines("src/a.py", trigger) == [2, 3]
