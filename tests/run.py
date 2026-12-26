"""Tests every rule against every capture.

  python3 tests/run.py                    with Snort 2.9
  python3 tests/run.py --engine suricata  with Suricata, as a second opinion (which rules fire, because
                                          it can report one packet twice: alone and as part of its stream)
  python3 tests/run.py --report FILE      also write the table as a web page
"""
from __future__ import annotations

import argparse
import html
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

from cases import CASES, KNOWN_MISSES
from make_captures import write

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "local.rules"


def snort(capture: Path, logs: Path) -> Counter:
    r = subprocess.run(["snort", "-q", "-N", "-A", "console", "-k", "none", "-l", str(logs), "-c", str(ROOT / "lab.conf"), "-r", str(capture)], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"Snort stopped: {(r.stderr or r.stdout)[-600:]}")
    return Counter(int(x) for x in re.findall(r"\[\*\*\] \[1:(\d+):\d+\]", r.stdout))


def suricata(capture: Path, logs: Path) -> Counter:
    rules = logs / "rules"
    rules.write_text(RULES.read_text())
    (logs / "eve.json").unlink(missing_ok=True)
    r = subprocess.run(["suricata", "-k", "none", "-r", str(capture), "-S", str(rules), "-l", str(logs)], capture_output=True, text=True)
    if r.returncode or "error parsing" in r.stdout + r.stderr:
        raise SystemExit(f"Suricata stopped: {(r.stdout + r.stderr)[-600:]}")
    return Counter(e["alert"]["signature_id"] for e in map(json.loads, (logs / "eve.json").read_text().splitlines()) if e["event_type"] == "alert")


def page(rows, engine) -> str:
    cells = "".join(f"<tr><td>{html.escape(n)}</td><td>{html.escape(w)}</td><td>{html.escape(', '.join(f'{k} x {v}' for k, v in sorted(want.items())) or 'none')}</td><td>{'passed' if ok else 'FAILED'}</td><td>{html.escape(KNOWN_MISSES.get(n, ''))}</td></tr>" for n, w, want, ok in rows)
    return f"<!doctype html><html lang=en><meta charset=utf-8><title>Rule tests</title><style>body{{font:16px/1.5 system-ui;margin:2rem;max-width:70rem}}td,th{{text-align:left;padding:.4rem .8rem;border-bottom:1px solid #ccc;vertical-align:top}}</style><h1>Rule tests with {engine}</h1><p>{sum(r[3] for r in rows)} of {len(rows)} captures gave exactly the expected alerts.</p><table><tr><th>Capture<th>What it is<th>Expected alerts<th>Result<th>Known limit</tr>{cells}</table></html>"


def main() -> int:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--engine", choices=["snort", "suricata"], default="snort")
    cli.add_argument("--report", type=Path)
    args = cli.parse_args()
    if not shutil.which(args.engine):
        raise SystemExit(f"{args.engine} is not installed. On Ubuntu: sudo apt install {args.engine}")
    rows = []
    with tempfile.TemporaryDirectory() as place:
        for name, (what, build, want) in CASES.items():
            capture = ROOT / "captures" / f"{name}.pcap"
            if build:
                capture = Path(place) / f"{name}.pcap"
                write(capture, build)
            got = {"snort": snort, "suricata": suricata}[args.engine](capture, Path(place))
            rows.append((name, what, want, got == Counter(want) if args.engine == "snort" else set(got) == set(want)))
            print(f"{'ok  ' if rows[-1][3] else 'FAIL'} {name:20}{what}" + ("" if rows[-1][3] else f"\n     expected {want}, got {dict(got)}"))
    missing = {int(s) for s in re.findall(r"sid:(\d+)", RULES.read_text())} - {s for _, _, want, _ in rows for s in want}
    if missing:
        print(f"No capture triggers {sorted(missing)}")
    good = sum(r[3] for r in rows)
    print(f"{good} of {len(rows)} captures gave {'exactly the expected alerts' if args.engine == 'snort' else 'the expected rules'} with {args.engine}.")
    if args.report:
        args.report.write_text(page(rows, args.engine), encoding="utf-8")
    return 0 if good == len(rows) and not missing else 1


if __name__ == "__main__":
    sys.exit(main())
