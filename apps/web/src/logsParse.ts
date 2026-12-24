export type LogKind = "access" | "error" | "other";

export type AccessRow = {
  raw: string;
  ip: string;
  time: string;
  method: string;
  path: string;
  status: string;
  bytes: string;
};

export type ErrorRow = {
  raw: string;
  time: string;
  level: string;
  client: string;
  message: string;
};

export function logKindFromPath(path: string): LogKind {
  const p = path.replace(/\\/g, "/").toLowerCase();
  const base = p.split("/").pop() || p;
  if (p.includes("/proxy_host_error/") || p.startsWith("proxy_host_error/")) return "error";
  if (base === "error.log" || base.startsWith("error.log.")) return "error";
  if (base === "fallback_error.log" || base.startsWith("fallback_error.log.")) return "error";
  if (p.includes("/proxy_host/") || p.startsWith("proxy_host/")) return "access";
  if (base === "fallback_access.log" || base.startsWith("fallback_access.log.")) return "access";
  if (base.startsWith("access.log")) return "access";
  return "other";
}

export function logHostLabel(path: string): string {
  const base = (path.split("/").pop() || path).replace(/\.log(\.\d+)?$/i, "");
  const rotated = (path.split("/").pop() || "").match(/\.log\.(\d+)$/i);
  const ssl = /\.ssl$/i.test(base);
  const host = base.replace(/\.ssl$/i, "").replace(/_/g, ".");
  const bits = [host];
  if (ssl) bits.push("SSL");
  if (rotated) bits.push(`.${rotated[1]}`);
  return bits.join(" · ");
}

const accessRe = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^"]*)" (\d{3}) (\S+)/;

export function parseAccessLine(line: string): AccessRow {
  const raw = line;
  const trimmed = line.trim();
  if (trimmed.startsWith("{")) {
    try {
      const j = JSON.parse(trimmed) as Record<string, unknown>;
      return {
        raw,
        ip: String(j.remote_addr || ""),
        time: String(j.time || ""),
        method: String(j.method || ""),
        path: String(j.uri || j.request || ""),
        status: String(j.status ?? ""),
        bytes: String(j.bytes ?? ""),
      };
    } catch {
      /* fall through */
    }
  }
  const m = trimmed.match(accessRe);
  if (!m) {
    return { raw, ip: "", time: "", method: "", path: trimmed, status: "", bytes: "" };
  }
  const req = m[4] || "";
  const path = req.replace(/\s+HTTP\/[\d.]+$/, "");
  return { raw, ip: m[1], time: m[2], method: m[3], path, status: m[5], bytes: m[6] };
}

const errorHeadRe = /^(\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\]/;
const errorClientRe = /(?:\[client |(?:^|[\s,])client: )(\S+?)(?:\]|,|\s|$)/;

export function parseErrorLine(line: string): ErrorRow {
  const raw = line;
  const head = line.match(errorHeadRe);
  const client = line.match(errorClientRe);
  return {
    raw,
    time: head?.[1] || "",
    level: (head?.[2] || "").toLowerCase(),
    client: (client?.[1] || "").replace(/,$/, ""),
    message: head ? line.slice(head[0].length).trim() : line,
  };
}

export function statusClass(status: string): string {
  const n = Number(status);
  if (!n) return "";
  return `${Math.floor(n / 100)}xx`;
}

export function groupRows<T>(rows: T[], keyFn: (row: T) => string): { key: string; rows: T[] }[] {
  const map = new Map<string, T[]>();
  for (const row of rows) {
    const key = keyFn(row) || "—";
    const bucket = map.get(key);
    if (bucket) bucket.push(row);
    else map.set(key, [row]);
  }
  return Array.from(map.entries()).map(([key, grouped]) => ({ key, rows: grouped }));
}
