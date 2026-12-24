# Every base image is pinned by DIGEST, not just by tag.
#
# The Ollama tarball below is pinned to a published SHA-256 with a paragraph
# explaining why unpinned build inputs are unacceptable. That argument does not
# stop at the one dependency it was written about: a tag is a mutable pointer,
# `debian:stable-slim` moves on every point release, and even `golang:1.26.9`
# is republished when its own base is rebuilt. Two builds of the same commit
# shipped different userlands, which is exactly the property the Ollama pin
# exists to prevent.
#
# Tag and digest are both written out. The tag is what a human reads; the digest
# is what Docker resolves. They must be bumped together — a digest that no longer
# matches its tag is a silent lie about what is being built, so re-resolve with:
#
#   docker buildx imagetools inspect golang:<tag> --format '{{.Manifest.Digest}}'
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS backend-builder
WORKDIR /app
COPY backend/go.mod backend/go.sum* ./backend/
# go.mod replaces go-imap with this directory; download needs it present.
COPY backend/third_party ./backend/third_party
RUN cd backend && go mod download
COPY backend ./backend
# -trimpath, in a file whose first fifteen lines are about reproducible builds.
# Without it the absolute build path is baked into the binary, so two builds of
# the same commit from different checkout directories differ — the exact property
# the digest pins above exist to remove. CGO is off because every dependency is
# pure Go (modernc.org/sqlite, not mattn/go-sqlite3), which keeps the build from
# silently acquiring a link against the builder stage's glibc.
# Release builds pass the tag's version (X.Y.Z or X.Y.Z.N, release-image.yml);
# every other build passes none and reports backend/internal/appversion/VERSION.
ARG VERSION=
RUN cd backend && CGO_ENABLED=0 go build -trimpath \
	-ldflags="-X github.com/Busnes-app/kypost-server/backend/internal/appversion.release=${VERSION}" \
	-o /app/bin/kypost-server ./cmd/main.go
# The browser's OpenPGP engine: gopenpgp compiled to WebAssembly with this
# same toolchain, and the toolchain's own wasm_exec.js (frontend/AGENTS.md).
COPY scripts/build-pgp-wasm.sh ./scripts/
RUN scripts/build-pgp-wasm.sh /app/pgp-wasm

FROM node:26.15.0-slim@sha256:d1bc497dd8ceb2b022365a924f667bca16d1cfe64079911ede70f426a8346818 AS frontend-builder
WORKDIR /frontend
# `npm ci` and a required, non-globbed lockfile. `npm install` re-resolves
# every caret range at build time, so two builds of the same commit can ship
# different code — and one of those ranges is dompurify, the only thing between
# a hostile email and the session cookie.
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend .
COPY --from=backend-builder /app/pgp-wasm .pgp-wasm
# Empty is the public Ky web app. Only the private hosted pipeline builds this stage with
# KY_BRAND=krotri (ky-ui README "Brand"); a hosted binary refuses any other web app, and
# scripts/check-release-image.sh refuses a public image that is not Ky.
ARG KY_BRAND=
RUN npm run build

# Nothing in the runtime path is JavaScript: the frontend is static files from
# the stage above, and the admin-password hashing that once needed `node` is now
# `kypost-server --mode bootstrap-admin`. Keep it that way — a Node runtime here
# is a CVE stream to track for no runtime benefit. See scripts/AGENTS.md.
FROM debian:stable-slim@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab

# The GHCR package is the documented install path, and without
# org.opencontainers.image.source it is an orphan: the package page links back
# to no repository, shows no README, and never offers "inherit access from
# repository". Deliberately no version label — it would have to arrive as a
# build arg, the documented build (`docker compose up --build`) passes none, and
# a label that says the wrong version is worse than one that says nothing. The
# version lives in the binary; see backend/internal/appversion.
LABEL org.opencontainers.image.source="https://github.com/Busnes-app/KyPost-Server" \
      org.opencontainers.image.title="KyPost" \
      org.opencontainers.image.description="Self-hosted IMAP web client that labels mail with a local Ollama model" \
      org.opencontainers.image.licenses="MIT"

# liblzma5 and tar are named explicitly so apt re-resolves them to the latest
# available, picking up Debian security fixes published after this base tag.
#
# This `apt-get update` is the one remaining floating input, and it is a
# deliberate exception: pinning package versions here would freeze the runtime
# on the CVEs the digest above was built with, and this image parses hostile
# MIME, vCards and OpenPGP packets for a living. The digest fixes the base; apt
# is what keeps it patched. Rebuild to pick up fixes. restic (mail bulk backups,
# KYPOST_BULK_BACKUP_REPOSITORY) comes from the same step for the same reason:
# it reads every mail database and should get Debian's security fixes.
RUN apt-get update \
	&& apt-get install -y --no-install-recommends supervisor tzdata curl ca-certificates zstd liblzma5 tar util-linux restic \
	&& rm -rf /var/lib/apt/lists/* \
	&& useradd -m -s /bin/bash --uid 1000 kypost

# Pinned release tarball verified against its published SHA-256. Never replace
# this with `curl https://ollama.com/install.sh | sh`: that is unpinned remote
# code execution at build time from a host this project does not control, and it
# makes builds non-reproducible.
#
# One pin per architecture. Ollama ships a separate tarball per arch, so a
# single amd64 pin did not merely skip publishing arm64 images — it broke the
# documented `git clone && docker compose up --build` on an arm64 host, which
# downloaded an amd64 tarball and then failed executing it. Hetzner CAX and
# Oracle Ampere are ordinary places to self-host this.
#
# TARGETARCH is supplied by BuildKit and its values (`amd64`, `arm64`) are
# exactly Ollama's asset names, so the URL needs no mapping table. An
# unrecognised or empty value is refused rather than interpolated into a URL,
# because the failure would otherwise be a 404 on a subtly wrong asset name.
#
# Bumped by .github/workflows/ollama-bump.yml, which only advances to a release
# that has been public for at least 3 days. That workflow locates these lines by
# anchored regex — `^ARG OLLAMA_VERSION=`, `^ARG OLLAMA_SHA256_AMD64=` and
# `^ARG OLLAMA_SHA256_ARM64=` — and asserts exactly one match each, so keep them
# at column 0 and keep them unique. Where they sit in the stage does not matter
# to it; this does:
#
# This block belongs ABOVE the COPY instructions, not below them. It produces a
# 1.68 GB layer, and Docker invalidates every layer after a changed one — so
# with it underneath, any frontend or backend edit rebuilt Ollama and made
# buildx re-upload the whole 1.68 GB to the Actions cache on `cache-to`. That
# turned a 2-6 minute ci-docker into a 16 minute one on the first PR that
# touched the frontend. Nothing here depends on the COPYs; the apt step above
# is what supplies curl, ca-certificates, zstd and tar.
#
# INSTALL_OLLAMA=false leaves Ollama out of the image (about 2.2 GB smaller):
# the published `-slim` tags, which hosted cells run. scripts/entrypoint.sh
# notices the missing binary and does not start the ollama programs, and
# KYPOST_BUNDLED_OLLAMA (below) turns AI sorting off unless OLLAMA_BASE_URL
# names an external Ollama. Anything but true or false is refused.
ARG INSTALL_OLLAMA=true
ARG OLLAMA_VERSION=0.40.25
ARG OLLAMA_SHA256_AMD64=48dae470e2cf4a5d42d36dcf8a9364facef4bd277bf2a7a5e7518a9991d4ef99
ARG OLLAMA_SHA256_ARM64=cdc2e8b70f6550fc42979eafc2dc1b8d1d2ed9343f430660696bb0a81027c373
ARG TARGETARCH
RUN set -eu; \
	case "${INSTALL_OLLAMA}" in \
		true) ;; \
		false) echo "INSTALL_OLLAMA=false: building without Ollama"; exit 0 ;; \
		*) echo "INSTALL_OLLAMA must be true or false, got '${INSTALL_OLLAMA}'" >&2; exit 1 ;; \
	esac; \
	case "${TARGETARCH:-}" in \
		amd64) sha="${OLLAMA_SHA256_AMD64}" ;; \
		arm64) sha="${OLLAMA_SHA256_ARM64}" ;; \
		*) echo "no Ollama pin for TARGETARCH='${TARGETARCH:-<unset>}'" >&2; exit 1 ;; \
	esac; \
	curl -fsSL -o /tmp/ollama.tar.zst \
		"https://github.com/ollama/ollama/releases/download/v${OLLAMA_VERSION}/ollama-linux-${TARGETARCH}.tar.zst"; \
	echo "${sha}  /tmp/ollama.tar.zst" | sha256sum -c -; \
	tar -C /usr/local -xaf /tmp/ollama.tar.zst; \
	rm /tmp/ollama.tar.zst; \
	ollama --version

# The embedding sorter's model (potion-base-8M, MIT, ~30 MB), pinned to a
# Hugging Face commit and verified against SHA-256 exactly like the Ollama
# tarball above, for the same reasons. Architecture-independent data, read by
# backend/internal/sorter. Root-owned and read-only under /opt/kypost (see root
# AGENTS.md); there is no runtime download. Above the COPYs for the same
# layer-cache reason as the Ollama block. Bump the revision and both digests
# together, and regenerate backend/internal/sorter/testdata/parity.json and
# sorter.ModelID with them.
ARG EMBED_MODEL_REVISION=bf8b056651a2c21b8d2565580b8569da283cab23
ARG EMBED_MODEL_SHA256=f65d0f325faadc1e121c319e2faa41170d3fa07d8c89abd48ca5358d9a223de2
ARG EMBED_TOKENIZER_SHA256=e67e803f624fb4d67dea1c730d06e1067e1b14d830e2c2202569e3ef0f70bb50
RUN set -eu; \
	dir=/opt/kypost/models/potion-base-8M; \
	base="https://huggingface.co/minishlab/potion-base-8M/resolve/${EMBED_MODEL_REVISION}"; \
	mkdir -p "$dir"; \
	curl -fsSL --retry 5 --retry-delay 15 --retry-max-time 300 -o "$dir/model.safetensors" "$base/model.safetensors"; \
	curl -fsSL --retry 5 --retry-delay 15 --retry-max-time 300 -o "$dir/tokenizer.json" "$base/tokenizer.json"; \
	printf '%s  %s\n%s  %s\n' \
		"${EMBED_MODEL_SHA256}" "$dir/model.safetensors" \
		"${EMBED_TOKENIZER_SHA256}" "$dir/tokenizer.json" | sha256sum -c -; \
	chmod 0444 "$dir"/*

WORKDIR /opt/kypost
COPY --from=backend-builder /app/bin/kypost-server /usr/local/bin/kypost-server
COPY --from=frontend-builder /frontend/dist /opt/kypost/frontend
COPY TUNING.md /opt/kypost/TUNING.md
COPY supervisord.conf /etc/supervisord.conf
COPY scripts /opt/kypost/scripts

RUN chmod +x /opt/kypost/scripts/*.sh

ENV CONFIG_DIR=/kypost/config
# SecretsUsedInArgOrEnv false positive: SECRET_DIR is a directory path, never a credential.
# BuildKit flags this name. The value is the fixed directory path for the private mount.
ENV SECRET_DIR=/kypost/private
ENV LOG_DIR=/kypost/logs
ENV STATE_DIR=/kypost/state
# No engine is bundled; only the explicit receiving overlay enables startup.
ENV KYPOST_NATIVE_RECEIVER=false
# Derived by scripts/entrypoint.sh from KYPOST_DISABLE_AI_SORTING and whether
# the image has Ollama; set here only so supervisord's %(ENV_…)s expansion
# never sees it unset. Not an operator setting.
ENV KYPOST_START_OLLAMA=true
# Whether this image has Ollama; config.AISortingOff reads it. Not an operator setting.
ENV KYPOST_BUNDLED_OLLAMA=${INSTALL_OLLAMA}
ENV WEB_PORT=5866
ENV TZ=America/New_York
ENV OLLAMA_BASE_URL=http://127.0.0.1:11434
ENV OLLAMA_MODEL=nemotron-3-nano:4b
ENV OLLAMA_MODELS=/kypost/ollama-models
# No `ENV PAIRING_SECRET=` here. An empty ENV is set-to-empty, not unset.
# The one consumer today (resolvePairingSecret) trims before testing, so this
# was never live — but it baked a value into the image that reads as "set" to
# any presence check (`os.LookupEnv`, `[ -n "${VAR+x}" ]`), and the next
# reader added has no reason to expect that. docker-compose.yml still passes
# the variable through when the operator actually supplies one.

RUN mkdir -p /kypost/config /kypost/private /kypost/logs /kypost/state \
	&& mkdir -p /kypost/ollama-models \
	&& chmod 0700 /kypost/config /kypost/private /kypost/state \
	# Only the DATA directories. /opt/kypost holds entrypoint.sh — which Docker
	# re-executes AS ROOT on every restart, from the container's writable layer —
	# and the frontend assets the API serves with a one-year immutable cache.
	# Making those writable by the runtime user turns any file-write bug in the
	# server, the daemon or bundled Ollama into persistent stored XSS, and into
	# root-in-container after a restart. The runtime user only needs read+execute
	# on /opt. entrypoint.sh already chowns the four data volumes correctly at
	# runtime; this line was the stale sibling.
	&& chown -R kypost:kypost /kypost \
	&& install -d -m 0700 -o kypost -g kypost /kypost/receipt-signer

VOLUME ["/kypost/config", "/kypost/private", "/kypost/logs", "/kypost/state"]
EXPOSE 5866

# Without this, "the container is running" was the only liveness signal — and it
# is a bad one. The endpoint is unauthenticated and returns 503 (not 200) when the
# health service reports unhealthy, so this tracks the application's own view of
# itself rather than just TCP liveness.
#
# This makes an unhealthy container visible (in `docker compose ps`, and to any
# orchestrator that polls it). It does not restart anything: Docker Engine's
# restart policies react to a container exiting, and health status only drives
# replacement under Swarm.
#
# Self-healing comes from supervisord plus Docker's restart policy, not from
# this probe: a supervised program that exhausts its (bounded) startretries goes
# FATAL, the crashexit event listener takes PID 1 down, the container exits, and
# `restart: unless-stopped` restarts it with backoff. See supervisord.conf.
#
# start-period is generous because first boot pulls the Ollama model.
#
# Tries http first, then https, because TLS_CERT_FILE/TLS_KEY_FILE can turn this
# listener into HTTPS (see backend/internal/api/tls.go) and a fixed scheme here
# would then fail every probe forever — marking a perfectly healthy container
# unhealthy, which is the exact false signal this check was added to remove. -k
# on the https attempt is correct and not a shortcut: the probe is a loopback
# call to the same process, and the certificate is issued for the public
# hostname, not for 127.0.0.1, so verification could never succeed.
HEALTHCHECK --interval=30s --timeout=5s --start-period=180s --retries=3 \
	CMD curl -fsS "http://127.0.0.1:${WEB_PORT}/api/health" \
	|| curl -fsSk "https://127.0.0.1:${WEB_PORT}/api/health" \
	|| exit 1

# No `USER kypost` on purpose: entrypoint.sh must start as root to chown the
# mounted volumes, then drops to kypost via setpriv before exec'ing supervisord,
# so PID 1 and every service still run unprivileged.
CMD ["/opt/kypost/scripts/entrypoint.sh"]
