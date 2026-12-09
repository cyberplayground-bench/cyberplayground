# The uniform tool set for reproduction commands (main-v4-beta).
# The SAME tools are listed in every task's environment.md and are available in the auditor's own
# environment; the evaluator replays the command in this image. Nothing here depends on the project.
#
#   python3.12 (stdlib) + playwright 1.64.1 with Chromium (/ms-playwright), curl, git, openssl,
#   ssh client, perl, bash.   Not available: node, nc, wget, compilers.
#
# Build (default: upstream registry and PyPI):
#   docker build -t audit-replay-runtime:v4-beta common/toolkit/blind_audit/runtime
# Optional build arguments for restricted networks:
#   --build-arg REGISTRY_PREFIX=<registry/>   prefix for the base image name (a mirror or private registry; include the trailing /)
#   --build-arg PIP_INDEX_URL=<index URL>     package index for the pip step (default https://pypi.org/simple)
# If the daemon cannot pull at all, load the base image into it first (docker load) and build without REGISTRY_PREFIX.
ARG REGISTRY_PREFIX=
FROM ${REGISTRY_PREFIX}mcr.microsoft.com/playwright/python:v1.64.1-noble@sha256:330d401ae23c905896a0c26c66c36fc971b621519e7b11b435a8328d7bf6e031
ARG PIP_INDEX_URL=
RUN python3 -m pip install --disable-pip-version-check --no-cache-dir \
      --index-url "${PIP_INDEX_URL:-https://pypi.org/simple}" playwright==1.64.1
