# Official 13.0.32 image with this fork's seaf-server, seafserv-gc, seaf-fsck and Go fileserver swapped in,
# plus startup fixes (exit on failed start, missing FileHistory index).
# Build from the repo root: docker build -f docker/Dockerfile -t seafile-mc:13.0.32-fork .
ARG BASE=seafileltd/seafile-mc:13.0.32

FROM ubuntu:24.04 AS c
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential autoconf automake libtool pkg-config intltool git ca-certificates curl python3 \
    libglib2.0-dev libjansson-dev libevent-dev libarchive-dev libcurl4-openssl-dev \
    libmariadb-dev-compat libsqlite3-dev uuid-dev libargon2-dev libjwt-dev libhiredis-dev \
    libssl-dev zlib1g-dev valac python-is-python3 cmake libonig-dev && rm -rf /var/lib/apt/lists/*
ARG GO_VERSION=1.26.0
RUN curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-$(dpkg --print-architecture).tar.gz" | tar -C /usr/local -xz
RUN git clone --depth=1 https://github.com/haiwen/libsearpc.git /libsearpc && cd /libsearpc \
    && ./autogen.sh && ./configure --prefix=/usr && make -j"$(nproc)" && make install
# The C fileserver (13.x default unless use_go_fileserver = true) needs haiwen's libevhtp fork
RUN git clone --depth=1 https://github.com/haiwen/libevhtp.git /libevhtp && cd /libevhtp \
    && cmake -DEVHTP_DISABLE_SSL=ON -DEVHTP_BUILD_SHARED=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON . \
    && make -j"$(nproc)" && make install
COPY . /src
WORKDIR /src
RUN ./autogen.sh && ./configure --prefix=/usr --disable-fuse --disable-python \
    && make -j"$(nproc)" -C lib && make -j"$(nproc)" -C common && make -j"$(nproc)" -C server
RUN cd fileserver && CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath -o /out/fileserver .
RUN cd fileserver && CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath -o /out/seahub-idle ./cmd/seahub-idle

FROM ${BASE}
ARG BIN=/opt/seafile/seafile-server-13.0.32/seafile/bin
COPY --from=c /out/fileserver ${BIN}/fileserver
COPY --from=c /out/seahub-idle /opt/webapi/seahub-idle
COPY --from=c /src/server/seaf-server ${BIN}/seaf-server
COPY --from=c /src/server/gc/seafserv-gc ${BIN}/seafserv-gc
COPY --from=c /src/server/gc/seaf-fsck ${BIN}/seaf-fsck
COPY docker/scripts/ensure_indexes.py /scripts/ensure_indexes.py
COPY docker/scripts/patch_image.py /tmp/patch_image.py
RUN python3 /tmp/patch_image.py && bash -n /scripts/enterpoint.sh && rm /tmp/patch_image.py
COPY docker/scripts/patch_seahub.py /tmp/patch_seahub.py
RUN python3 /tmp/patch_seahub.py /opt/seafile/seafile-server-13.0.32/seahub/seahub && rm /tmp/patch_seahub.py
