#!/usr/bin/env python3
"""Turn a hosted MX's proxy log lines into node_exporter textfile metrics.

Reads the container's JSON log lines on stdin and prints Prometheus text on stdout. The host
timer passes one window of the MX container's own journald stream (filtered by container, for
example `journalctl CONTAINER_NAME=kypost-mx-mx-1 --since ... -o cat`), so the values are totals
for that window, exported as gauges, not monotonic counters.

Only the proxy's count-only "mx proxy session" lines (receiving_mx_proxy.go) and the helper's
"mx dnsbl lookup" lines (receiving_dnsbl.go) are read. Other
lines, such as Maddy's transit log, are skipped. A text (non-JSON) line naming one of those
events, or a JSON line that claims to be one but is malformed (unknown field value, a
sessions count that is not 1-6 ASCII digits or exceeds --ceiling), is skipped and counted in
kypost_mx_proxy_bad_lines. Only the fixed label values
below are ever printed, so no address, domain or IP can reach the metrics (shared MX design,
"Ops"). The counts are best-effort: any process in the container could write a line of the
same shape.
"""
import argparse
import json
import re
import sys

ACTIONS = ("admit", "refuse", "release")
TARGETS = ("mailbox", "feedback")
REASONS = ("global", "listener", "peer")
SESSIONS = re.compile(r"[0-9]{1,6}")
# The MX helper's "mx dnsbl lookup" lines (receiving_dnsbl.go): each target's possible results.
DNSBL = {"brbl": ("listed", "error"), "spamcop": ("listed", "error"),
         "resolver": ("off", "misconfigured"), "slots": ("busy",)}


def collect(lines, ceiling):
    events = {(a, t): 0 for a in ACTIONS for t in TARGETS}
    refusals = {(t, r): 0 for t in TARGETS for r in REASONS}
    in_use, bad = None, 0
    dnsbl = {(t, r): 0 for t, results in DNSBL.items() for r in results}
    for line in lines:
        try:
            entry = json.loads(line)
        except (ValueError, RecursionError):
            # Maddy's own transit lines are text and are skipped; a text line naming one of
            # our events means a non-JSON logger wrote it, which must not read as zero.
            if "mx proxy session" in line or "mx dnsbl lookup" in line:
                bad += 1
            continue
        if not isinstance(entry, dict):
            continue
        if entry.get("message") == "mx dnsbl lookup":
            key = (entry.get("target"), entry.get("result"))
            if entry.get("actor") != "mx-helper" or entry.get("action") != "lookup" or key not in dnsbl:
                bad += 1
            else:
                dnsbl[key] += 1
            continue
        if entry.get("message") != "mx proxy session":
            continue
        action, target, sessions, reason = entry.get("action"), entry.get("target"), entry.get("sessions"), entry.get("reason")
        if (entry.get("actor") != "mx-proxy" or action not in ACTIONS or target not in TARGETS
                or not isinstance(sessions, str) or not SESSIONS.fullmatch(sessions) or int(sessions) > ceiling
                or (action == "refuse") != (reason is not None) or (reason is not None and reason not in REASONS)):
            bad += 1
            continue
        if action == "refuse":
            refusals[target, reason] += 1
        events[action, target] += 1
        # Admission is shared by both listeners, so the latest line holds the host's total.
        in_use = int(sessions)
    return events, refusals, in_use, bad, dnsbl


def render(events, refusals, in_use, bad, dnsbl):
    out = ["# HELP kypost_mx_proxy_sessions MX proxy session events in this window, by listener and event (best-effort).",
           "# TYPE kypost_mx_proxy_sessions gauge"]
    out += [f'kypost_mx_proxy_sessions{{listener="{t}",event="{a}"}} {events[a, t]}' for a in ACTIONS for t in TARGETS]
    out += ["# HELP kypost_mx_proxy_refusals MX proxy refusals in this window, by listener and the limit that refused.",
            "# TYPE kypost_mx_proxy_refusals gauge"]
    out += [f'kypost_mx_proxy_refusals{{listener="{t}",reason="{r}"}} {refusals[t, r]}' for t in TARGETS for r in REASONS]
    out += ["# HELP kypost_mx_dnsbl_lookups MX blocklist lookup outcomes in this window: listings, failed lookups (not listed), an off or misconfigured resolver, busy slots.",
            "# TYPE kypost_mx_dnsbl_lookups gauge"]
    out += [f'kypost_mx_dnsbl_lookups{{list="{t}",result="{r}"}} {dnsbl[t, r]}' for t, results in DNSBL.items() for r in results]
    out += ["# HELP kypost_mx_proxy_bad_lines Lines in this window shaped like proxy or blocklist lines but malformed, skipped.",
            "# TYPE kypost_mx_proxy_bad_lines gauge",
            f"kypost_mx_proxy_bad_lines {bad}"]
    if in_use is not None:
        out += ["# HELP kypost_mx_proxy_sessions_in_use Sessions in use at the window's last proxy line.",
                "# TYPE kypost_mx_proxy_sessions_in_use gauge",
                f"kypost_mx_proxy_sessions_in_use {in_use}"]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ceiling", type=int, default=64, help="the profile's session limit (default 64, the 16gib profile)")
    options = parser.parse_args()
    with open(sys.stdin.fileno(), encoding="utf-8", errors="replace", closefd=False) as stdin:
        sys.stdout.write(render(*collect(stdin, options.ceiling)))
