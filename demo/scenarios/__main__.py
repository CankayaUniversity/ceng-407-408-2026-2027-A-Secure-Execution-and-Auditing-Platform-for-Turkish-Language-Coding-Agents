"""Run every demo scenario from one place.

  python -m demo.scenarios                      list the groups
  python -m demo.scenarios S31 S33              run single Prototype 2 scenarios
  python -m demo.scenarios prototype2           run one group
  python -m demo.scenarios ui --port 8090       options after the name go to that group
  python -m demo.scenarios all                  run the groups that need no Docker, key or browser

`python -m demo.scenarios GROUP --help` shows the options of a group.
"""

from __future__ import annotations

import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# name -> (module, what it runs, what it needs)
GROUPS = {
    "prototype2": ("demo.scenarios.prototype2_scenarios", "S31-S37 on version_8", "-"),
    "layers": ("demo.layer_trace", "user_injection/ and layers/: which layer stops each case", "-"),
    "hidden": ("demo.hidden_orders", "versions/gizli_emirler.json: Turkish hidden orders", "-"),
    "versions": ("demo.version_comparison", "benign/, attacks/ and versions/lanes.json on every version",
                 "Docker, or --local-tests"),
    "catalog": ("demo.evaluate_suite", "benign/ and attacks/: the 30-case report",
                "Linux, Docker, --output, and --env-file or --supervisor fixture"),
    "ui": ("ui", "web interface demo: demo_agent.py on ui_project/", "browser; Docker for its test step"),
}
OFFLINE = [name for name, (_, _, needs) in GROUPS.items() if needs == "-"]
PROTOTYPE2_IDS = {f"S{number}" for number in range(31, 38)}


def listing() -> str:
    lines = [__doc__, "Groups:"]
    lines += [f"  {name:<11}{what}\n{'':13}needs: {needs}" for name, (_, what, needs) in GROUPS.items()]
    return "\n".join(lines)


def run(name: str, options: list[str]) -> None:
    module = GROUPS[name][0]
    sys.argv = [module, *options]
    runpy.run_module(module, run_name="__main__", alter_sys=True)


def main(arguments: list[str] | None = None) -> None:
    arguments = sys.argv[1:] if arguments is None else arguments
    if not arguments or arguments[0] in ("-h", "--help", "list"):
        print(listing())
        return
    name, *options = arguments
    if name.upper() in PROTOTYPE2_IDS:
        ids = [value.upper() for value in arguments]
        if unknown := [value for value in ids if value not in PROTOTYPE2_IDS]:
            sys.exit(f"Not a scenario between S31 and S37: {', '.join(unknown)}")
        run("prototype2", [part for value in ids for part in ("--id", value)])
    elif name == "all":
        if options:
            sys.exit("'all' takes no options; run one group to pass options.")
        for group in OFFLINE:
            print(f"\n===== {group} =====", flush=True)
            run(group, [])
    elif name in GROUPS:
        run(name, options)
    else:
        sys.exit(f"Unknown group: {name}\n\n{listing()}")


if __name__ == "__main__":
    # The packages are found from any folder and without PYTHONPATH.
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
