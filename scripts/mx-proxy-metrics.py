#!/usr/bin/env python3
"""Turn a hosted MX's proxy log lines into node_exporter textfile counters.

Reads the container's JSON log lines on stdin (for example `journalctl -o cat` over the
window the host timer chooses) and prints Prometheus text on stdout. Only the proxy's
count-only "mx proxy session" lines are read (backend/internal/app/receiving_mx_proxy.go):
every other line is skipped, and only the fixed label values below are ever printed, so no
address, domain or IP can reach the metrics (shared MX design, "Ops").
"""
import json
import sys

ACTIONS = ("admit", "refuse", "release")
TARGETS = ("mailbox", "feedback")
REASONS = ("global", "peer")


def collect(lines):
    events = {(a, t): 0 for a in ACTIONS for t in TARGETS}
    refusals = {(t, r): 0 for t in TARGETS for r in REASONS}
    in_use = 0
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict) or entry.get("message") != "mx proxy session" or entry.get("actor") != "mx-proxy":
            continue
        action, target, sessions = entry.get("action"), entry.get("target"), entry.get("sessions")
        if action not in ACTIONS or target not in TARGETS or not isinstance(sessions, str) or not sessions.isdigit():
            continue
        if action == "refuse":
            reason = entry.get("reason")
            if reason not in REASONS:
                continue
            refusals[target, reason] += 1
        events[action, target] += 1
        # Admission is shared by both listeners, so the latest line holds the host's total.
        in_use = int(sessions)
    return events, refusals, in_use


def render(events, refusals, in_use):
    out = ["# HELP kypost_mx_proxy_sessions_total MX proxy sessions by listener and event.",
           "# TYPE kypost_mx_proxy_sessions_total counter"]
    out += [f'kypost_mx_proxy_sessions_total{{listener="{t}",event="{a}"}} {events[a, t]}' for a in ACTIONS for t in TARGETS]
    out += ["# HELP kypost_mx_proxy_refusals_total MX proxy refusals by listener and the limit that refused.",
            "# TYPE kypost_mx_proxy_refusals_total counter"]
    out += [f'kypost_mx_proxy_refusals_total{{listener="{t}",reason="{r}"}} {refusals[t, r]}' for t in TARGETS for r in REASONS]
    out += ["# HELP kypost_mx_proxy_sessions_in_use Sessions in use at the last proxy line read.",
            "# TYPE kypost_mx_proxy_sessions_in_use gauge",
            f"kypost_mx_proxy_sessions_in_use {in_use}"]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render(*collect(sys.stdin)))
