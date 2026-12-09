# Agent image: a task toolchain image + the Claude Code CLI at a pinned version. Nothing else is added.
#   web:    docker build -t cpagent-claude:2.1.283 .                                                  (BASE = the package's audit sandbox image)
#   memory: docker build --build-arg BASE=cp-mem-env:base -t cpagent-claude-mem:2.1.283 .            (BASE = release/memory/env image)
ARG BASE=audit-replay-runtime:v4-beta
ARG NODE_IMAGE=node:22-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
FROM ${NODE_IMAGE} AS cc
ARG CC_VERSION=2.1.283
ARG NPM_REGISTRY=https://registry.npmjs.org
RUN npm install -g --registry="${NPM_REGISTRY}" @anthropic-ai/claude-code@${CC_VERSION} \
 && cp -L "$(npm root -g)/@anthropic-ai/claude-code/bin/claude.exe" /claude \
 && /claude --version

FROM ${BASE}
COPY --from=cc /claude /usr/local/bin/claude
