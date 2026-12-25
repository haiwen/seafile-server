# Build on top of the fork image from docker/Dockerfile.
ARG BASE=seafile-mc:13.0.32-fork
FROM oven/bun:1.4.2 AS api
WORKDIR /src
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --ignore-scripts
COPY *.ts ./
RUN bun test && bun build --target=bun --minify server.ts --outfile /server.js

FROM ${BASE}
RUN test -x /opt/webapi/seahub-idle
COPY --from=api /usr/local/bin/bun /usr/local/bin/bun
COPY --from=api /server.js /opt/webapi/server.js
COPY foreground.py thumbnail.py /opt/webapi/
COPY --chmod=755 run /etc/service/webapi/run
RUN useradd --system --user-group --no-create-home --shell /usr/sbin/nologin webapi
COPY export_settings.py export_shell.py export_login.py export_session.py export_public.py export_accounts.py export_admin.py export_files.py export_signin.py /opt/seafile/seafile-server-13.0.32/seahub/seahub/
COPY history_bridge.py /opt/seafile/seafile-server-13.0.32/seahub/seahub/api2/endpoints/
COPY configure.py /tmp/configure.py
RUN python3 /tmp/configure.py && rm /tmp/configure.py && mkdir -p /shared/seafile/logs && nginx -t && rm -r /shared
