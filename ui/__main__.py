"""Start the web interface.

  python -m ui                                demo mode: the task runs on a copy of a scenario's sample project
  python -m ui --workspace PATH               live mode: the task runs on PATH, which is changed

In both modes the agent and the Supervisor are real models. Both need GEMINI_API_KEY (environment or the
project's .env; the agent may use another service through LLM_BASE_URL, LLM_MODEL, LLM_API_KEY).
Without a key the page does not start.
"""

from __future__ import annotations

import argparse
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m ui", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workspace", type=Path, help="Project folder the agent may change.")
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data/ui")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    import uvicorn

    from ui.server import create_ui, live_models

    try:
        app = create_ui(args.data_dir, workspace=args.workspace, models=live_models())
    except (ValueError, OSError) as error:
        parser.error(str(error))
    url = f"http://127.0.0.1:{args.port}/?token={app.state.token}"
    print(f"\nGüvenli Ajan arayüzü / Secure Agent UI:\n  {url}\n", flush=True)
    if not args.no_browser:
        threading.Timer(1.0, webbrowser.open, [url]).start()
    uvicorn.run(app, host="127.0.0.1", port=args.port, access_log=False)


if __name__ == "__main__":
    main()
