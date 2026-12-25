#!/usr/bin/env python3
"""Prove launcher flags and unqualified executables fail before config creation."""
import hashlib
import os
import signal
import time
from pathlib import Path
import subprocess
import tempfile

launcher = Path(__file__).resolve().with_name("start-receiving.sh")
assert os.getuid() != 0, "run this check as an unprivileged user"
with tempfile.TemporaryDirectory(prefix="kypost-launch-refusal-") as directory:
    root = Path(directory)
    config = root / "config"
    config.mkdir(mode=0o700)
    engine = root / "engine"
    engine.write_text("unqualified engine, never executed\n")
    engine.chmod(0o555)
    link = root / "link"
    link.symlink_to(engine)
    writable = root / "writable"
    writable.write_text(engine.read_text())
    writable.chmod(0o755)
    flags = ("KYPOST_NATIVE_RECEIVER", "KYPOST_NATIVE_MAIL", "KYPOST_NATIVE_RECEIVING")
    environment = {**os.environ, **dict.fromkeys(flags, "true"), "CONFIG_DIR": str(config), "KYPOST_RECEIVER_BINARY": str(engine)}
    cases = [({flag: "false"}, "enable all three native receiver flags") for flag in flags]
    cases += [({}, "engine hash differs"), ({"KYPOST_RECEIVER_BINARY": str(link)}, "regular nonsymlink file"), ({"KYPOST_RECEIVER_BINARY": str(writable)}, "regular nonsymlink file")]
    # An MX host (KYPOST_RECEIVING_REMOTE) needs the receiver flag and multi mode only.
    mx = {"KYPOST_RECEIVING_REMOTE": str(root / "remote.json"), "KYPOST_NATIVE_MAIL": "false", "KYPOST_NATIVE_RECEIVING": "false"}
    cases += [({**mx, "KYPOST_TENANCY": "single"}, "an MX host needs"), ({**mx, "KYPOST_TENANCY": "multi", "KYPOST_NATIVE_RECEIVER": "false"}, "an MX host needs")]
    # A hosted MX needs its pinned hash (KYPOST_MADDY_SHA256), well formed and matching;
    # every other install refuses the variable and keeps the built-in 0.9.8 (and transitional 0.9.5) hash.
    hosted = {**mx, "KYPOST_TENANCY": "multi"}
    good = hashlib.sha256(engine.read_bytes()).hexdigest()
    cases += [(hosted, "a hosted MX needs KYPOST_MADDY_SHA256")]
    cases += [({**hosted, "KYPOST_MADDY_SHA256": bad}, "a hosted MX needs KYPOST_MADDY_SHA256") for bad in (good[:-1], good.upper(), good + "0", "g" * 64, " " + good[1:])]
    cases += [({**hosted, "KYPOST_MADDY_SHA256": "0" * 64}, "engine hash differs from KYPOST_MADDY_SHA256")]
    cases += [({"KYPOST_MADDY_SHA256": good}, "applies only to a hosted MX")]
    for overrides, reason in cases:
        result = subprocess.run(["/bin/sh", str(launcher)], env={**environment, **overrides}, capture_output=True, text=True, timeout=5)
        assert result.returncode != 0 and reason in result.stderr, (reason, result.stdout, result.stderr)
        assert not list(config.iterdir()), "refused launcher wrote configuration"

    # Self-hosted transition: accepts qualified (0.9.8) silently, accepts qualified_legacy (0.9.5)
    # with an upgrade warning, and rejects any other binary. Hosted ignores qualified_legacy.
    bin_dir = root / "selfhost-bin"
    bin_dir.mkdir()
    helper = bin_dir / "kypost-server"
    helper.write_text("#!/bin/sh\necho 'rendered-selfhost'\n")
    helper.chmod(0o555)
    eng_new = root / "eng-098"
    eng_new.write_text("#!/bin/sh\necho ran-098\n")
    eng_new.chmod(0o555)
    eng_old = root / "eng-095"
    eng_old.write_text("#!/bin/sh\necho ran-095\n")
    eng_old.chmod(0o555)
    h_new = hashlib.sha256(eng_new.read_bytes()).hexdigest()
    h_old = hashlib.sha256(eng_old.read_bytes()).hexdigest()
    ltext = launcher.read_text()
    old_q = [line for line in ltext.splitlines() if line.startswith("qualified=")][0]
    old_ql = [line for line in ltext.splitlines() if line.startswith("qualified_legacy=")][0]
    sh_copy = root / "selfhost-launcher.sh"
    sh_copy.write_text(ltext.replace(old_q, f"qualified={h_new}", 1).replace(old_ql, f"qualified_legacy={h_old}", 1))
    sh_env = {**environment, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    r_new = subprocess.run(["/bin/sh", str(sh_copy)], env={**sh_env, "KYPOST_RECEIVER_BINARY": str(eng_new)}, capture_output=True, text=True, timeout=5)
    assert r_new.returncode == 0 and "ran-098" in r_new.stdout and "transitional Maddy 0.9.5" not in r_new.stderr, (r_new.stdout, r_new.stderr)
    r_old = subprocess.run(["/bin/sh", str(sh_copy)], env={**sh_env, "KYPOST_RECEIVER_BINARY": str(eng_old)}, capture_output=True, text=True, timeout=5)
    assert r_old.returncode == 0 and "ran-095" in r_old.stdout and "transitional Maddy 0.9.5" in r_old.stderr, (r_old.stdout, r_old.stderr)
    r_hosted_legacy = subprocess.run(
        ["/bin/sh", str(sh_copy)],
        env={**sh_env, **hosted, "KYPOST_RECEIVER_BINARY": str(eng_old), "KYPOST_MADDY_SHA256": h_new},
        capture_output=True, text=True, timeout=5,
    )
    assert r_hosted_legacy.returncode != 0 and "engine hash differs from KYPOST_MADDY_SHA256" in r_hosted_legacy.stderr, (r_hosted_legacy.stdout, r_hosted_legacy.stderr)
print("ok: partial flags, wrong hash, symlink and writable engine refuse before configuration; self-hosted accepts transitional 0.9.5 with warning")

# The MX loop, on a copy of the launcher whose engine hash and tick are the only changes:
# a changed profile restarts the engine, an unchanged or failed fetch does not, a dead
# engine or proxy exits nonzero, and SIGTERM stops both and exits 0.
with tempfile.TemporaryDirectory(prefix="kypost-mx-loop-") as directory:
    root = Path(directory)
    config, bin_dir = root / "config", root / "bin"
    config.mkdir(mode=0o700)
    bin_dir.mkdir()
    starts, profile, proxy_pid = root / "starts", root / "profile", root / "proxy"
    engine = root / "engine"
    engine.write_text(f"#!/bin/sh\necho $$ >> {starts}\necho helper-event >> \"$KYPOST_RECEIVING_EVENT_LOG\"\ntrap 'exit 0' TERM\nwhile :; do sleep 0.1; done\n")
    engine.chmod(0o555)
    helper = bin_dir / "kypost-server"
    helper.write_text(f"#!/bin/sh\nif [ \"$2\" = dnsbl-check ]; then [ -z \"$BAD_DNSBL\" ]; exit; fi\nif [ \"$2\" = mx-proxy ]; then\n"
                      f"  echo $$ > {proxy_pid}\n  trap 'exit 0' TERM\n  while :; do sleep 0.1; done\nfi\n"
                      f"[ -f {profile} ] && cat {profile}\n")
    helper.chmod(0o555)
    digest = hashlib.sha256(engine.read_bytes()).hexdigest()
    text = launcher.read_text()
    assert text.count("sleep 5 &") == 1
    copy = root / "launcher.sh"
    copy.write_text(text.replace("sleep 5 &", "sleep 0.05 &"))
    profile.write_text("v1\n")
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "CONFIG_DIR": str(config), "KYPOST_RECEIVER_BINARY": str(engine),
           "KYPOST_NATIVE_RECEIVER": "true", "KYPOST_TENANCY": "multi", "KYPOST_RECEIVING_REMOTE": str(root / "remote.json"), "KYPOST_MADDY_SHA256": digest}

    def wait_for(check, what):
        deadline = time.monotonic() + 10
        while not check():
            assert time.monotonic() < deadline, what
            time.sleep(0.05)

    def count():
        return len(starts.read_text().splitlines()) if starts.exists() else 0

    def launch():
        proc = subprocess.Popen(["/bin/sh", str(copy)], env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, start_new_session=True)
        processes.append(proc)
        wait_for(lambda: count() == 1 and proxy_pid.exists(), "MX children did not start")
        return proc

    def gone(pid):
        return not Path(f"/proc/{pid}").exists()

    processes = []
    try:
        proc = launch()
        proxy = int(proxy_pid.read_text())
        time.sleep(4)  # more than one 60-tick refresh with the same profile
        assert count() == 1, "an unchanged profile restarted the engine"
        profile.unlink()  # a failed fetch keeps the running profile
        time.sleep(4)
        assert count() == 1 and (config / "receiving.conf").read_text() == "v1\n", "a failed fetch changed the engine"
        profile.write_text("v2\n")
        wait_for(lambda: count() == 2, "a changed profile did not restart the engine")
        assert (config / "receiving.conf").read_text() == "v2\n"
        assert proxy == int(proxy_pid.read_text()), "Maddy restart also restarted proxy"
        engine_pid = int(starts.read_text().splitlines()[-1])
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=10) == 0, proc.stderr.read()
        # Helpers Maddy starts write their event lines to the launcher's stderr.
        assert proc.stderr.read().count("helper-event") == 2, "engine children cannot reach the launcher's stderr"
        assert gone(proxy) and gone(engine_pid), "launcher left a child running"
        assert not [p for p in config.iterdir() if p.name != "receiving.conf"], "temporary profile left behind"

        for name in ("Maddy", "MX proxy"):
            starts.unlink()
            proxy_pid.unlink()
            proc = launch()
            engine_pid = int(starts.read_text())
            proxy = int(proxy_pid.read_text())
            os.kill(engine_pid if name == "Maddy" else proxy, signal.SIGKILL)
            assert proc.wait(timeout=10) != 0 and f"{name} exited" in proc.stderr.read()
            assert gone(proxy) and gone(engine_pid), "launcher left a sibling running"

        # A malformed blocklist resolver setting refuses the MX before Maddy or the proxy start.
        starts.unlink()
        proxy_pid.unlink()
        bad = subprocess.run(["/bin/sh", str(copy)], env={**env, "BAD_DNSBL": "1"}, capture_output=True, text=True, timeout=10)
        assert bad.returncode != 0 and "KYPOST_DNSBL_RESOLVER must be off or a loopback IP:port" in bad.stderr, bad.stderr
        assert not starts.exists() and not proxy_pid.exists(), "a refused blocklist setting still started the MX"
    finally:
        for proc in processes:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
print("ok: MX reload keeps the proxy; either child exiting or SIGTERM stops both; helper events reach the launcher stderr; a bad blocklist resolver refuses")
