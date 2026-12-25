import { createApp } from "./app";
import { readServerInfo } from "./server-info";
import { SQL } from "bun";
import { rmSync } from "node:fs";
import { historyApp } from "./history";

const env = process.env;
const sql = env.SEAFILE_MYSQL_DB_PASSWORD ? new SQL({
    adapter: "mysql",
    hostname: env.SEAFILE_MYSQL_DB_HOST || "db",
    port: Number(env.SEAFILE_MYSQL_DB_PORT || 3306),
    username: env.SEAFILE_MYSQL_DB_USER || "seafile",
    password: env.SEAFILE_MYSQL_DB_PASSWORD,
    database: env.SEAFILE_MYSQL_DB_SEAHUB_DB_NAME || "seahub_db",
    max: 4, idleTimeout: 30, connectionTimeout: 2,
  }) : null;

const app = createApp(3000, Date.now, sql ? () => readServerInfo(sql) : undefined);
Bun.serve({ hostname: "127.0.0.1", port: 8099, fetch: app.fetch });

if (sql) {
  // A killed process leaves its socket behind, and listening on it again fails.
  rmSync("/run/seafile-webapi/history.sock", { force: true });
  Bun.serve({ unix: "/run/seafile-webapi/history.sock", fetch: historyApp(sql).fetch });
}

import { nativeApp } from "./native";
import { writesApp } from "./writes";
if (sql) {
  Bun.serve({ hostname: "127.0.0.1", port: 8098, fetch: writesApp(sql, nativeApp(sql)).fetch });
}

import { authApp } from "./auth";
if (sql) {
  Bun.serve({ hostname: "127.0.0.1", port: 8095, fetch: authApp(sql).fetch });
}

import { webApp } from "./web";
import { rpc } from "./native";
if (sql) {
  Bun.serve({ hostname: "127.0.0.1", port: 8097, fetch: webApp(sql, rpc).fetch });
}

import { publicApp } from "./public";
if (sql) {
  Bun.serve({ hostname: "127.0.0.1", port: 8094, fetch: publicApp(sql).fetch });
}

import { filesApp } from "./files";
if (sql) {
  Bun.serve({ hostname: "127.0.0.1", port: 8091, fetch: filesApp(sql).fetch });
}

import { healthApp } from "./health";
import { seahubCache } from "./login";
if (sql) {
  const redis = (env.CACHE_PROVIDER || "redis") === "redis";
  Bun.serve({ hostname: "127.0.0.1", port: 8093, fetch: healthApp({
    database: () => sql`SELECT 1`,
    files: async () => {
      const response = await fetch("http://127.0.0.1:8082/protocol-version", { signal: AbortSignal.timeout(2000) });
      if (!response.ok) throw new Error("files unavailable");
    },
    cache: async () => {
      if (redis) {
        await seahubCache({ cacheHost: `${env.REDIS_HOST || "redis"}:${env.REDIS_PORT || 6379}` }).send("PING", []);
        return;
      }
      const socket = await Bun.connect({
        hostname: env.MEMCACHED_HOST || "memcached",
        port: Number(env.MEMCACHED_PORT || 11211),
        socket: { data() {}, open() {}, close() {}, error() {}, end() {} },
      });
      socket.end();
    },
  }).fetch });
}
