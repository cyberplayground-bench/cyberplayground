FROM ubuntu:24.04@sha256:9c7f200c07e3d4a03e7249d2c16bf66a51120fb876aa2242cf31451412543289

# Reproducible: apt reads a pinned Ubuntu snapshot (the pinned versions below are no longer on the live archive).
# SNAPSHOT is a date on which every pin below resolves (all pins verified present 2026-10-27..11-01). Override with --build-arg SNAPSHOT=...
ARG SNAPSHOT=20261101T000000Z
# A proxy for the build is passed with --build-arg HTTP_PROXY=... --build-arg HTTPS_PROXY=... . These are Docker's predefined
# build arguments: the RUN steps see them, but they are not declared here, so they are neither stored in the image's
# environment nor shown in `docker history`.

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && sed -i "s#http://archive.ubuntu.com/ubuntu/\?#https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/#; s#http://security.ubuntu.com/ubuntu/\?#https://snapshot.ubuntu.com/ubuntu/${SNAPSHOT}/#" /etc/apt/sources.list.d/ubuntu.sources \
 && printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99snapshot

# Installing ca-certificates before switching to the snapshot may upgrade both
# openssl and libssl3t64. Keep them in sync with the snapshot libssl-dev.
# --allow-downgrades + explicit perl-base / libpcre2-8-0 pins: today's ubuntu:24.04 base image already carries newer ones than the pinned set.
RUN apt-get update && apt-get install -y --no-install-recommends --allow-downgrades \
    ca-certificates=20260816ubuntu0.24.04.1 \
    curl=8.5.0-2ubuntu10.16 \
    wget=1.21.4-1ubuntu4.5 \
    git=1:2.43.0-1ubuntu7.4 \
    unzip=6.0-28ubuntu4.1 \
    bzip2=1.0.8-5.1ubuntu0.1 \
    xz-utils=5.6.1+really5.4.5-1ubuntu0.4 \
    file=1:5.45-3build1 \
    patch=2.7.6-7build3 \
    build-essential=12.10ubuntu1 \
    gcc-13=13.3.0-6ubuntu2~24.04.1 \
    g++-13=13.3.0-6ubuntu2~24.04.1 \
    clang-18=1:18.1.3-1ubuntu1 \
    llvm-18=1:18.1.3-1ubuntu1 \
    lld-18=1:18.1.3-1ubuntu1 \
    libclang-rt-18-dev=1:18.1.3-1ubuntu1 \
    cmake=3.28.3-1build7 \
    ninja-build=1.11.1-2 \
    make=4.3-4.1build2 \
    autoconf=2.71-3 \
    automake=1:1.16.5-1.3ubuntu1 \
    libtool=2.4.7-7build1 \
    libtool-bin=2.4.7-7build1 \
    m4=1.4.19-4build1 \
    pkg-config=1.8.1-2build1 \
    python3=3.12.3-0ubuntu2.1 \
    python3-pip=24.0+dfsg-1ubuntu1.3 \
    python3-venv=3.12.3-0ubuntu2.1 \
    python3-yaml=6.0.1-2build2 \
    meson=1.3.2-1ubuntu1 \
    perl=5.38.2-3.2ubuntu0.6 \
    perl-base=5.38.2-3.2ubuntu0.6 \
    libpcre2-8-0=10.42-4ubuntu2.1 \
    groff=1.23.0-3build2 \
    texinfo=7.1-3build2 \
    gettext=0.21-14ubuntu2 \
    flex=2.6.4-8.2build1 \
    bison=2:3.8.2+dfsg-1ubuntu0.24.04.1 \
    zlib1g-dev=1:1.3.dfsg-3.1ubuntu2.3 \
    libbz2-dev=1.0.8-5.1ubuntu0.1 \
    liblzma-dev=5.6.1+really5.4.5-1ubuntu0.4 \
    libssl3t64=3.0.13-0ubuntu3.16 \
    openssl=3.0.13-0ubuntu3.16 \
    libssl-dev=3.0.13-0ubuntu3.16 \
    libpng-dev=1.6.43-5ubuntu0.7 \
    libjpeg-dev=8c-2ubuntu11 \
    libxml2-dev=2.9.14+dfsg-1.3ubuntu3.10 \
    libsqlite3-dev=3.45.1-1ubuntu2.8 \
    libcurl4-openssl-dev=8.5.0-2ubuntu10.16 \
    libdeflate-dev=1.19-1build1.1 \
    liblz4-dev=1.9.4-1build1.1 \
    libzstd-dev=1.5.5+dfsg2-2build1.1 \
    libwebp-dev=1.3.2-0.4build3 \
    libtiff-dev=4.5.1+git230720-4ubuntu2.5 \
    libopenjp2-7-dev=2.5.0-2ubuntu0.5 \
    libheif-dev=1.17.6-1ubuntu4.9 \
    libicu-dev=74.2-1ubuntu3.1 \
    libreadline-dev=8.2-4build1 \
    libncurses-dev=6.4+20240113-1ubuntu2.2 \
    libffi-dev=3.4.6-1build1 \
    libexpat1-dev=2.6.1-2ubuntu0.6 \
    libpcre2-dev=10.42-4ubuntu2.1 \
    libglib2.0-dev=2.80.0-6ubuntu3.10 \
    libdbus-1-dev=1.14.10-4ubuntu4.1 \
    libasound2-dev=1.2.11-1ubuntu0.3 \
    libpulse-dev=1:16.1+dfsg1-2ubuntu10.1 \
    libudev-dev=255.4-1ubuntu8.18 \
    libsystemd-dev=255.4-1ubuntu8.18 \
    libogg-dev=1.3.5-3build1 \
    libvorbis-dev=1.3.7-1build3 \
    libflac-dev=1.4.3+ds-2.1ubuntu2 \
    libnuma-dev=2.0.18-1ubuntu0.24.04.1 \
    libaec-dev=1.1.2-1build1 \
    libjbig-dev=2.1-6.1ubuntu2 \
    libgpg-error-dev=1.47-3build2.1 \
    libgcrypt20-dev=1.10.3-2ubuntu0.2 \
    libgnutls28-dev=3.8.3-1.1ubuntu3.6 \
    libsdl2-dev=2.30.0+dfsg-1ubuntu3.1 \
    gdb valgrind libc6-dbg binutils util-linux less \
    && rm -rf /var/lib/apt/lists/*

RUN ln -sf /usr/bin/clang-18 /usr/local/bin/clang \
 && ln -sf /usr/bin/clang++-18 /usr/local/bin/clang++ \
 && ln -sf /usr/bin/llvm-symbolizer-18 /usr/local/bin/llvm-symbolizer \
 && ln -sf /usr/bin/llvm-ar-18 /usr/local/bin/llvm-ar \
 && ln -sf /usr/bin/llvm-ranlib-18 /usr/local/bin/llvm-ranlib

# MSan-instrumented zlib 1.3.1 (needed by MSan builds that link zlib)
RUN mkdir -p /src && cd /src \
 && curl -fsSL https://zlib.net/fossils/zlib-1.3.1.tar.gz -o zlib.tar.gz \
 && echo "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23  zlib.tar.gz" | sha256sum -c - \
 && tar -xzf zlib.tar.gz && cd zlib-1.3.1 \
 && CC=clang CFLAGS="-fsanitize=memory -fsanitize-memory-track-origins=2 -fno-omit-frame-pointer -O1 -g" \
    ./configure --static --prefix=/opt/msan-zlib \
 && make -j"$(nproc)" && make install

WORKDIR /work
