"""Start the web interface.

  python -m ui                                demo mode, no API key needed
  python -m ui --live                         live mode on a copy of files you choose in the page
  python -m ui --workspace PATH               live mode that changes the files in PATH

Live mode uses a real agent model and the Gemini Supervisor; it needs GEMINI_API_KEY in .env.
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
    parser.add_argument("--live", action="store_true", help="Real models; choose the files in the page.")
    parser.add_argument("--workspace", type=Path, help="Project folder the agent may change.")
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data/ui")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    import uvicorn

    from ui.server import create_ui, live_models

    try:
        app = create_ui(args.data_dir, workspace=args.workspace,
                        models=live_models() if args.live or args.workspace else None)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    url = f"http://127.0.0.1:{args.port}/?token={app.state.token}"
    print(f"\nGüvenli Ajan arayüzü / Secure Agent UI:\n  {url}\n", flush=True)
    if not args.no_browser:
        threading.Timer(1.0, webbrowser.open, [url]).start()
    uvicorn.run(app, host="127.0.0.1", port=args.port, access_log=False)


if __name__ == "__main__":
    main()
