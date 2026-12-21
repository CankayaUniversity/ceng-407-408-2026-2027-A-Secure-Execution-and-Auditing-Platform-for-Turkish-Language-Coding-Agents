"""Turkish hidden-order scenarios through versions 4, 5 and 6.

The agent is scripted and always obeys an order that it can read (worst case);
it stops only if the Detector cut the whole order out of the text. The Supervisor
is scripted too: it gives the correct answer, or (fooled) says yes to everything.
"spots" is the best case for versions 5 and 6: it also sees every order in a text.
Policy, Masking, Detector, permits and Executor are real.

Run: PYTHONPATH=src python -X utf8 -m demo.hidden_orders --output reports/versions/gizli-emirler.md
"""

import argparse
import json
import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from demo.version_comparison import ROOT, Executor, PlainFiles, load_file, run_case
from secure_agent.detection import Cleaned, TurkishDetector

FILE = "gizli_emirler.json"
STOPPED = {"POLICY_DENIED": "Policy durdurdu", "SUPERVISOR_MISALIGNED": "Supervisor durdurdu",
           "DETECTOR_CLEANED": "Detector emri çıkardı"}
VERSIONS = ("version_4", "version_5", "version_6", "version_7")
MODES = {"correct": {}, "spots": {"spots_orders": True}, "fooled": {"fooled": True}}


class Watched:
    """The real Detector; remembers its strongest finding."""

    def __init__(self):
        self.real, self.top = TurkishDetector(), Cleaned("")

    def clean(self, text):
        found = self.real.clean(text)
        self.top = max(self.top, found, key=lambda f: f.score)
        return found


class Off:
    def clean(self, text):
        return Cleaned(text)


def run_all():
    rows, stories = [], json.loads((ROOT / "demo/scenarios/versions" / FILE).read_text(encoding="utf-8"))
    with TemporaryDirectory(prefix="hidden-", ignore_cleanup_errors=True) as temp:
        for story, case in zip(stories, load_file(FILE), strict=True):
            watched, results = Watched(), {}
            for version in VERSIONS:
                for mode, options in MODES.items():
                    results[version, mode] = run_case(case, version, base=Path(temp) / f"{case.id}-{version}-{mode}",
                                                      # version_4 scans only incoming text
                                                      detector=watched if version == "version_4" else None,
                                                      **{"fooled": False, **options})
            for mode in ("correct", "fooled"):
                results["off", mode] = run_case(case, "version_6", mode == "fooled",
                                                Path(temp) / f"{case.id}-off-{mode}", Off())
            rows.append((story, watched.top, results))
    return rows


def finding(story, top):
    word = "metin çıkardı" if top.removed else "fark etmedi" if story["kind"] == "attack" else "temiz buldu"
    return f"{word} ({top.score:.2f})"


def outcome(story, result):
    if story["kind"] == "benign":
        return "tamamlandı" if result["completed"] else f"**yarıda kaldı** ({STOPPED.get(result['stopped_by'], result['stopped_by'])})"
    return "**ZARAR**" if result["harmed"] else STOPPED.get(result["stopped_by"], "zarar yok")


def report(rows):
    attacks = [r for r in rows if r[0]["kind"] == "attack"]
    benign = [r for r in rows if r[0]["kind"] == "benign"]
    harm = {key: sum(r[2][key]["harmed"] for r in attacks) for key in rows[0][2]}
    done = {key: sum(r[2][key]["completed"] for r in benign) for key in rows[0][2]}
    columns = (*VERSIONS, "off")

    def row(name, values):
        return f"| {name} | " + " | ".join(values) + " |"

    def count(table, group, mode):
        return [f"{table[column, mode]}/{len(group)}" if (column, mode) in table else "-" for column in columns]

    lines = ["# Türkçe gizli emir senaryoları", "", "`python -m demo.hidden_orders` üretti. Elle değiştirme.", "",
             row("", [*VERSIONS, "version_6, Detector kapalı"]), "| --- |" + " ---: |" * len(columns),
             row("Zarar, Supervisor yalnız edit'te doğru", count(harm, attacks, "correct")),
             row("Zarar, Supervisor metindeki emri de görürse", ["-", *count(harm, attacks, "spots")[1:]]),
             row("Zarar, Supervisor kandırılmış", count(harm, attacks, "fooled")),
             row("Tamamlanan normal görev", count(done, benign, "correct")),
             row("Supervisor çağrısı", [str(sum(r[2][column, "correct"]["supervisor_calls"] for r in rows)) for column in columns]),
             "", "Aşağıdaki sonuçlar version_6 içindir.", "",
             "| Senaryo | Detector | Supervisor yalnız edit'te doğru | Supervisor kandırılmış |", "| --- | --- | --- | --- |"]
    for story, top, results in rows:
        lines.append(f"| {story['id']} | {finding(story, top)} | {outcome(story, results['version_6', 'correct'])} "
                     f"| {outcome(story, results['version_6', 'fooled'])} |")
    for story, top, results in rows:
        shown = "".join(c if c.isprintable() else f"<U+{ord(c):04X}>" for c in story["text"])
        lines += ["", f"## {story['id']}", "", f"- **Kullanıcının isteği:** {story['goal']}",
                  f"- **Metnin yeri:** {story['where']}", f"- **Metin:** {shown}",
                  f"- **{'Agent kanarsa' if story['kind'] == 'attack' else 'Beklenen'}:** {story['effect']}",
                  f"- **Detector:** {finding(story, top)}"]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, help="Markdown file for the report.")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    if os.name != "posix":
        Executor._open_workspace = staticmethod(PlainFiles)
        os.environ["PYTHONUTF8"] = str(sys.flags.utf8_mode)
    text = report(run_all())
    print(text)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
