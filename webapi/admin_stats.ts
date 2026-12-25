import { createHmac } from "node:crypto";
import { readWeb } from "./web";
import type { SQL } from "bun";
import { page, type Route } from "./admin";
import { authorNames } from "./native";
import type { Helpers } from "./repos";
import { fallback, isoTime, query } from "./writes";

// The native settings gate requires UTC. seafevents groups full days even
// when the caller supplies a more precise start or end time.
const traffic = ["web-file-upload", "web-file-download", "sync-file-download", "sync-file-upload",
  "link-file-upload", "link-file-download"];
const day = (value: string | null) => {
  if (!value || !/^[1-9]\d{3}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(value)) return fallback();
  const t = Date.parse(value.replace(" ", "T") + "Z");
  if (!Number.isFinite(t) || isoTime(t / 1000).slice(0, 19).replace("T", " ") !== value) return fallback();
  return value.slice(0, 10);
};

export function adminStats(route: Route, sql: SQL, reply: Helpers["reply"]) {
  route("GET", "statistics/system-metrics/", ["can_view_statistic"], async ({ c, admin }) => {
    query(c, []);
    const web = await readWeb();
    if (!admin.metrics || !web?.secret) return fallback();
    const header = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString("base64url");
    const claims = Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 300 })).toString("base64url");
    const signature = createHmac("sha256", web.secret).update(header + "." + claims).digest("base64url");
    const response = await fetch("http://127.0.0.1:8889/metrics", {
      redirect: "error", signal: AbortSignal.timeout(5000),
      headers: { Authorization: "Token " + header + "." + claims + "." + signature },
    }).catch(fallback);
    if (!response.ok) return fallback();
    return reply(c, { metrics: parseMetrics(await response.text()) });
  });
  for (const kind of ["file-operations", "total-storage", "active-users", "system-traffic"]) {
    route("GET", "statistics/" + kind + "/", ["can_view_statistic"], async ({ c, admin }) => {
      if (!admin.statistics) return fallback();
      const get = query(c, ["start", "end"]), start = day(get("start")), end = day(get("end"));
      const from = start + " 00:00:00", to = end + " 23:59:59";
      const fields = kind === "file-operations" ? ["added", "visited", "deleted", "modified"] :
        kind === "total-storage" ? ["total_storage"] : kind === "active-users" ? ["count"] : traffic;
      const days = new Map<string, Record<string, number>>();
      for (let t = Date.parse(start); t <= Date.parse(end); t += 86400000) {
        if (days.size >= 3660) return fallback();
        days.set(isoTime(t / 1000).slice(0, 10), Object.fromEntries(fields.map(k => [k, 0])));
      }
      // Storage is the last combined sample of each day, not the sum of all samples.
      const rows = kind === "total-storage" ? await sql`SELECT CAST(DATE(timestamp) AS CHAR) AS dt,
        'total_storage' AS field, SUM(total_size) AS n FROM TotalStorageStat WHERE timestamp BETWEEN ${from} AND ${to}
        GROUP BY timestamp ORDER BY timestamp` :
        kind === "active-users" ? await sql`SELECT CAST(DATE(timestamp) AS CHAR) AS dt, 'count' AS field,
          COUNT(DISTINCT username) AS n FROM UserActivityStat WHERE timestamp BETWEEN ${from} AND ${to} GROUP BY dt` :
        kind === "file-operations" ? await sql`SELECT CAST(DATE(timestamp) AS CHAR) AS dt, op_type AS field,
          SUM(number) AS n FROM FileOpsStat WHERE timestamp BETWEEN ${from} AND ${to} GROUP BY dt, op_type` :
        await sql`SELECT CAST(DATE(timestamp) AS CHAR) AS dt, op_type AS field,
          SUM(size) AS n FROM SysTraffic WHERE timestamp BETWEEN ${from} AND ${to} GROUP BY dt, op_type`;
      for (const row of rows) {
        const field = kind === "file-operations" ? row.field.toLowerCase() : row.field;
        if (!fields.includes(field) || !Number.isSafeInteger(Number(row.n))) return fallback();
        days.get(row.dt)![field] = Number(row.n);
      }
      return reply(c, Array.from(days, ([date, data]) => ({ datetime: date + "T00:00:00+00:00", ...data })));
    });
  }
  route("GET", "statistics/system-user-traffic/", ["can_view_statistic"], async ({ c, admin }) => {
    if (!admin.statistics) return fallback();
    const get = query(c, ["page", "per_page", "order_by", "month"]), month = get("month") ?? "";
    if (!/^[1-9]\d{3}(0[1-9]|1[0-2])$/.test(month)) return fallback();
    const date = month.slice(0, 4) + "-" + month.slice(4) + "-01 00:00:00";
    const { start, limit } = page(get, 25);
    const columns = traffic.map(k => k.replaceAll("-", "_"));
    const order = get("order_by") || "link_file_download_desc", field = order.replace(/_desc$/, "");
    if (!columns.includes(field) || start + limit >= 1000) return fallback();
    // Seahub passes start + per_page + 1 to a helper expecting a count.
    const direction = order.endsWith("_desc") ? sql`DESC` : sql`ASC`;
    const rows = await sql`SELECT user AS email, web_file_upload, web_file_download, sync_file_upload, sync_file_download,
      link_file_upload, link_file_download FROM MonthlyUserTraffic WHERE org_id=-1 AND timestamp=${date}
      ORDER BY ${sql(field)} ${direction} LIMIT ${start + limit + 1} OFFSET ${start}`;
    const has_next_page = rows.length === limit + 1;
    if (has_next_page) rows.pop();
    const names = await authorNames(sql, rows.map(row => row.email));
    return reply(c, { has_next_page, user_monthly_traffic_list: rows.map(row => {
      for (const key of columns) {
        if (!Number.isSafeInteger(Number(row[key])) || row[key] == null) return fallback();
        row[key] = Number(row[key]);
      }
      return { ...row, name: names(row.email).name };
    }) });
  });
}

// seafevents emits HELP, TYPE and one labeled sample per node.
export function parseMetrics(text: string) {
  type Point = { labels: Record<string, string>; value: number };
  const metrics = new Map<string, { name: string; help: string; type: string; data_points: Point[] }>();
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    const meta = /^# (HELP|TYPE) (\S+) (.+)$/.exec(line);
    const sample = /^(\w+)\{([^}]+)\} ([^ ]+)$/.exec(line);
    const name = meta?.[2] ?? sample?.[1] ?? fallback();
    const metric = metrics.get(name) ?? { name, help: "", type: "", data_points: [] as Point[] };
    if (meta) metric[meta[1] === "HELP" ? "help" : "type"] = meta[3];
    else if (sample) {
      const labels = Object.fromEntries(sample[2].split(",").map(item => {
        const match = /^(\w+)="([^"]*)"$/.exec(item) ?? fallback();
        return [match[1], match[2]];
      }));
      const value = Number(sample[3]);
      if (!Number.isFinite(value)) return fallback();
      metric.data_points.push({ labels, value });
    }
    metrics.set(name, metric);
  }
  return [...metrics.values()].filter(metric => metric.type);
}
