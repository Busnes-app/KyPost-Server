#!/usr/bin/env python3
"""Check image and mounted-root permissions through the real entrypoint."""
import argparse
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import uuid


# A version-1 mail domain (test-only public challenge) that startup must migrate.
LEGACY_DOMAIN = json.dumps({"domain": "example.test", "issuer": "https://idp.example", "token": "0" * 64, "expiresAt": 4102444800})

CHECK = '''import json, os, pathlib, signal, stat
try:
    assert os.getuid() != 0, "services still run as root"
    for name in ("config", "private", "state"):
        root = pathlib.Path("/kypost") / name
        info = root.stat()
        assert stat.S_IMODE(info.st_mode) == 0o700, "data root is not owner-only: " + name
        assert info.st_uid == os.getuid(), "data root has the wrong owner: " + name
    for path in ("/opt/kypost", "/opt/kypost/scripts/entrypoint.sh", "/opt/kypost/frontend"):
        assert not os.access(path, os.W_OK), "runtime user can rewrite executable assets"
    sentinel = pathlib.Path("/kypost/state/existing-mail")
    assert sentinel.read_bytes() == b"test-only retained bytes", "existing data changed"
    assert stat.S_IMODE(sentinel.stat().st_mode) == 0o640, "chmod changed descendant modes"
    for name in ("admin.env", "first-run-password.txt"):
        info = (pathlib.Path("/kypost/config") / name).stat()
        assert info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600, "bootstrap secret metadata is unsafe"
    config = pathlib.Path("/kypost/config")
    assert json.loads((config / "native-domain.json").read_text()) == {"migratedTo": "native-domains.json"}, "native storage migration did not run"
    for path in config.rglob("*"):
        assert path.stat().st_uid == os.getuid(), "native migration left a file not owned by the runtime user: " + path.name
    print("ok: real entrypoint protects mounted roots and retains existing data", flush=True)
except Exception as error:
    print("refused: " + str(error), flush=True)
    raise
finally:
    os.kill(1, signal.SIGTERM)
'''


def check(image):
    image_check = '''import os, pathlib, stat
for name in ("config", "private", "state", "receipt-signer"):
    root = (pathlib.Path("/kypost") / name).stat()
    assert stat.S_IMODE(root.st_mode) == 0o700, "image root is not owner-only: " + name
    assert root.st_uid == os.getuid(), "image root has the wrong owner: " + name
print("ok: image data roots are owner-only")
'''
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", "kypost", "--entrypoint", "python3", image, "-c", image_check], check=True, timeout=20)
    with tempfile.TemporaryDirectory(prefix="kypost-private-roots-") as directory:
        root = Path(directory)
        (root / "check.py").write_text(CHECK)
        (root / "supervisord.conf").write_text('''[supervisord]
nodaemon=true
loglevel=debug
logfile=/kypost/logs/supervisord.log
pidfile=/tmp/supervisord.pid
[program:check]
command=python3 /tmp/check-private-roots.py
startsecs=0
autorestart=false
stdout_logfile=NONE
stderr_logfile=NONE
''')
        # CI host and image UIDs may differ; these test inputs contain no secrets.
        for path in root.iterdir():
            path.chmod(0o644)
        name = "kypost-private-roots-" + uuid.uuid4().hex
        command = ["docker", "run", "--rm", "--name", name, "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "SETUID", "--cap-add", "SETGID", "--security-opt", "no-new-privileges", "-e", "KYPOST_BIND=127.0.0.1", "-e", "PUSH_RELAY_URL=", "-e", "APNS_RELAY_URL="]
        for source, target in (("check.py", "/tmp/check-private-roots.py"), ("supervisord.conf", "/etc/supervisord.conf")):
            command += ["--mount", f"type=bind,source={root / source},target={target},readonly"]
        # Seed permissive runtime-owned roots without FOWNER, then test real startup.
        # Only disposable container volumes are changed; no host mail data mounts.
        command += ["--entrypoint", "/bin/sh", image, "-ec", "chown root:root /kypost/config /kypost/private /kypost/state; chmod 0777 /kypost/config /kypost/private /kypost/state; printf 'test-only retained bytes' > /kypost/state/existing-mail; chmod 0640 /kypost/state/existing-mail; printf '%s' " + shlex.quote(LEGACY_DOMAIN) + " > /kypost/config/native-domain.json; chown kypost:kypost /kypost/config /kypost/private /kypost/state; exec /opt/kypost/scripts/entrypoint.sh"]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            assert result.returncode == 0, result.stdout + result.stderr
            assert "ok: real entrypoint protects mounted roots and retains existing data" in result.stdout, result.stdout + result.stderr
            print("ok: real entrypoint protects mounted roots and retains existing data")
        finally:
            subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True, check=False, timeout=20)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", help="locally built KyPost image")
    check(parser.parse_args().image)
