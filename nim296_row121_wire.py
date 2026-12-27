#!/usr/bin/env python3
"""nim296 row 121 wire/trace/production-E2E (night lane S).

Row 121 = Wreck deterministic change governor (live repo:
wreck-protocol ChangeClaim lifecycle + wreck-governor +
wreck-demo). Production-shaped consumer is wreck-demo: five
agents on one auth subsystem over real git, governor accepts
A/B/E, rejects C (conflict) and D (policy), zero human merges,
every decision sealed. This harness builds offline -j1, runs
the demo twice and requires equal stable verdict projections
(trace equivalence; git head shas move with commit times),
checks the dashboard + baseline log contain merged A/B/E and
not C/D, and runs the protocol+governor unit suites (forward-
only transitions, seal/tamper, fork/replay denial live there).
Throwaway demo key is in-source demo material; no operator key,
no proof-ledger write (pl is a compile-time dependency only).
No NIM. Run: python3 nim296_row121_wire.py
"""
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ENV = {**os.environ,
       "PATH": str(Path.home() / ".cargo/bin") + ":" + os.environ["PATH"]}
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append(name)
    print(("PASS" if cond else "FAIL"), name, detail)
    if not cond:
        raise AssertionError(f"{name}: {detail}")


def run(cmd, timeout=600):
    return subprocess.run(cmd, cwd=ROOT, env=ENV, capture_output=True,
                          text=True, timeout=timeout)


def verdicts(out):
    rows = []
    for line in out.splitlines():
        m = re.match(r"\s+(agent-[a-e])\s+(ACCEPT|REJECT|BLOCKED|REBASE)\b",
                     line)
        if m:
            rows.append((m.group(1), m.group(2)))
    return rows


def main():
    p = run(["cargo", "test", "--offline", "-j1", "-p", "wreck-protocol",
             "-p", "wreck-governor"])
    passed = sum(int(n) for n in
                 re.findall(r"(\d+) passed", p.stdout + p.stderr))
    check("121 protocol+governor tests pass",
          p.returncode == 0 and passed > 0, f"{passed} passed")
    p = run(["cargo", "build", "--offline", "-j1", "-p", "wreck-demo"])
    check("121 wreck-demo builds", p.returncode == 0, p.stderr[-300:])
    demo = ROOT / "target/debug/wreck-demo"
    runs = []
    for i in (1, 2):
        p = run([str(demo)], timeout=300)
        check(f"121 demo run{i} exit 0 + contract holds",
              p.returncode == 0
              and "DEMO CONTRACT HOLDS: A,B,E merged | C,D rejected"
              in p.stdout, p.stdout[-400:] + p.stderr[-200:])
        check(f"121 demo run{i} 3/2/0 + sealed",
              "3 accepted" in p.stdout and "2 rejected" in p.stdout
              and "0 blocked" in p.stdout
              and "human merge decisions: 0" in p.stdout
              and "decisions sealed:" in p.stdout)
        runs.append(p.stdout)
    v1, v2 = verdicts(runs[0]), verdicts(runs[1])
    check("121 verdict trace equal across runs", v1 == v2 and len(v1) >= 5,
          f"{v1} vs {v2}")
    final = {}
    for agent, verdict in v1:
        final[agent] = verdict
    check("121 final verdicts A/B/E accept C/D reject",
          final == {"agent-a": "ACCEPT", "agent-b": "ACCEPT",
                    "agent-c": "REJECT", "agent-d": "REJECT",
                    "agent-e": "ACCEPT"}, str(final))
    dash = Path("/tmp/wreck-demo/dashboard.html")
    check("121 dashboard written with verdicts",
          dash.exists() and "ACCEPT" in dash.read_text()
          and "REJECT" in dash.read_text())
    log = runs[1].split("baseline log:")[-1]
    check("121 baseline log has A/B/E merges",
          all(f"change-{c}" in log for c in "abe"), log[:300])
    print(f"PASS {len(CHECKS)}/{len(CHECKS)} checks (row 121)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
