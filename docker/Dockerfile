# syntax=docker/dockerfile:1

# Reproducible build environment for kstuff-ng.
#
# The toolchain requirements below are the ones the CI installs (see
# .github/workflows/build.yml): the PS5 payload SDK, yasm/nasm, a host C
# compiler for the vendored isa-l_crypto objects, and a SQLite amalgamation
# built for the Prospero target (src/ldr/sqlite_triggers.c needs sqlite3.h and
# -lsqlite3).
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    clang-18 \
    cmake \
    gcc \
    git \
    lld-18 \
    llvm-18 \
    make \
    nasm \
    ninja-build \
    python3 \
    python3-pyelftools \
    unzip \
    wget \
    xz-utils \
    yasm \
    && rm -rf /var/lib/apt/lists/*

RUN ln -sf /usr/bin/clang-18 /usr/bin/clang && \
    ln -sf /usr/bin/clang++-18 /usr/bin/clang++ && \
    ln -sf /usr/bin/ld.lld-18 /usr/bin/ld.lld && \
    ln -sf /usr/bin/llvm-config-18 /usr/bin/llvm-config

# Install the PS5 payload SDK. Pinning SDK_SHA256 keeps the build reproducible.
ARG SDK_URL=https://github.com/ps5-payload-dev/sdk/releases/latest/download/ps5-payload-sdk.zip
ARG SDK_SHA256=
RUN wget -q "$SDK_URL" -O /tmp/sdk.zip \
    && if [ -n "$SDK_SHA256" ]; then echo "$SDK_SHA256  /tmp/sdk.zip" | sha256sum --check; fi \
    && unzip -q /tmp/sdk.zip -d /opt \
    && test -f /opt/ps5-payload-sdk/toolchain/prospero.mk \
    && rm /tmp/sdk.zip

# SQLite 3.46.1 for the Prospero target (same version and checksum as CI).
ARG SQLITE_URL=https://www.sqlite.org/2024/sqlite-amalgamation-3460100.zip
ARG SQLITE_SHA256=77823cb110929c2bcb0f5d48e4833b5c59a8a6e40cdea3936b99e199dbbe5784
RUN wget -q "$SQLITE_URL" -O /tmp/sqlite.zip \
    && echo "$SQLITE_SHA256  /tmp/sqlite.zip" | sha256sum --check \
    && unzip -q /tmp/sqlite.zip -d /tmp \
    && /opt/ps5-payload-sdk/bin/prospero-clang -O2 -fPIC \
       -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION \
       -c /tmp/sqlite-amalgamation-3460100/sqlite3.c -o /tmp/sqlite3.o \
    && mkdir -p /opt/ps5-payload-sdk/target/user/homebrew/lib \
    && /opt/ps5-payload-sdk/bin/prospero-ar rcs \
       /opt/ps5-payload-sdk/target/user/homebrew/lib/libsqlite3.a /tmp/sqlite3.o \
    && cp /tmp/sqlite-amalgamation-3460100/sqlite3.h \
       /opt/ps5-payload-sdk/target/include/sqlite3.h \
    && rm -rf /tmp/sqlite.zip /tmp/sqlite-amalgamation-3460100 /tmp/sqlite3.o

ENV PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
ENV PATH="/opt/ps5-payload-sdk/bin:${PATH}"

WORKDIR /src
CMD ["bash"]
