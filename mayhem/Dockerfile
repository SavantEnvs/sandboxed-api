# syntax=docker/dockerfile:1.7
#
# Commit image for google/sandboxed-api (Sandbox2 + SAPI), built on the org base.
#
#   DOCKER_BUILDKIT=1 docker build -f mayhem/Dockerfile --build-arg COMMIT=$(git rev-parse HEAD) -t sapi .
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# Upstream's CMake build pulls these with FetchContent at configure time (cmake/*.cmake; same URLs
# and sha256 as upstream pins). They are fetched once here, read-only, and build.sh points
# FETCHCONTENT_SOURCE_DIR_<NAME> at a writable copy of each (libunwind runs ./configure and libcap
# generates headers inside their source trees), so the build and every re-run are offline.
USER root
RUN set -eux; \
    fetch() { name="$1"; url="$2"; sha="$3"; d="/opt/toolchains/deps/$name"; \
      mkdir -p "$d/src"; curl -fsSL --retry 3 -o /tmp/dep.tgz "$url"; \
      echo "$sha  /tmp/dep.tgz" | sha256sum -c -; \
      tar -xzf /tmp/dep.tgz --strip-components=1 -C "$d/src"; rm -f /tmp/dep.tgz; }; \
    fetch abseil-cpp-20260526.0 https://github.com/abseil/abseil-cpp/releases/download/20260526.0/abseil-cpp-20260526.0.tar.gz 6e1aee535473414164bf83e4ebc40240dec71a4701f8a642d906e95bea1aea0c; \
    fetch protobuf-34.1 https://github.com/protocolbuffers/protobuf/releases/download/v34.1/protobuf-34.1.tar.gz e4e6ff10760cf747a2decd1867741f561b216bd60cc4038c87564713a6da1848; \
    fetch libunwind-1.8.3 https://github.com/libunwind/libunwind/releases/download/v1.8.3/libunwind-1.8.3.tar.gz be30d910e67f58d82e753231f1357f326a1a088acf126b21ff77e60aab19b90b; \
    fetch libcap-2.27 https://www.kernel.org/pub/linux/libs/security/linux-privs/libcap2/libcap-2.27.tar.gz 260b549c154b07c3cdc16b9ccc93c04633c39f4fb6a4a3b8d1fa5b8a9c3f5fe8; \
    fetch googletest-1.17.0 https://github.com/google/googletest/releases/download/v1.17.0/googletest-1.17.0.tar.gz 65fab701d9829d38cb77c14acdc431d2108bfdbf8979e40eb8ae567edf10b27c; \
    fetch benchmark-1.9.5 https://github.com/google/benchmark/archive/refs/tags/v1.9.5.tar.gz 9631341c82bac4a288bef951f8b26b41f69021794184ece969f8473977eaa340; \
    fetch zlib-1.3.2 https://github.com/madler/zlib/releases/download/v1.3.2/zlib-1.3.2.tar.gz bb329a0a2cd0274d05519d61c667c062e06990d72e125ee2dfa8de64f0119d16; \
    chmod -R a+rX,go-w /opt/toolchains/deps

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
