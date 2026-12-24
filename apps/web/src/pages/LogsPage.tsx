import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import HelpTip from "../components/HelpTip";
import {
  groupRows,
  logHostLabel,
  logKindFromPath,
  parseAccessLine,
  parseErrorLine,
  statusClass,
  type AccessRow,
  type ErrorRow,
  type LogKind,
} from "../logsParse";

type LogFile = {
  path: string;
  category: string;
  kind?: string;
  name: string;
  size: number;
  mod_time: string;
};

type TailResp = {
  path: string;
  category: string;
  kind?: string;
  size: number;
  mod_time: string;
  lines: string[];
  truncated: boolean;
};

type AuditItem = {
  id: number;
  actor_email: string;
  action: string;
  resource_type: string;
  resource_id: string;
  ip: string;
  created_at: string;
};

type TabId = "files" | "audit";
type KindTab = "all" | LogKind;
type AccessGroup = "none" | "status" | "ip";
type ErrorGroup = "none" | "level" | "client";

const KIND_TABS: KindTab[] = ["all", "access", "error", "other"];
const STATUS_CLASSES = ["all", "2xx", "3xx", "4xx", "5xx"] as const;
const ERROR_LEVELS = ["all", "emerg", "alert", "crit", "error", "warn", "notice", "info", "debug"] as const;

function formatSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function fileKind(f: LogFile): LogKind {
  const k = (f.kind || logKindFromPath(f.path)) as LogKind;
  return k === "access" || k === "error" ? k : "other";
}

export default function LogsPage() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<TabId>("files");
  const [files, setFiles] = useState<LogFile[]>([]);
  const [category, setCategory] = useState("all");
  const [kind, setKind] = useState<KindTab>("access");
  const [selected, setSelected] = useState("");
  const [lines, setLines] = useState(200);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<(typeof STATUS_CLASSES)[number]>("all");
  const [methodFilter, setMethodFilter] = useState("all");
  const [levelFilter, setLevelFilter] = useState<(typeof ERROR_LEVELS)[number]>("all");
  const [accessGroup, setAccessGroup] = useState<AccessGroup>("none");
  const [errorGroup, setErrorGroup] = useState<ErrorGroup>("none");
  const [rawView, setRawView] = useState(false);
  const [tail, setTail] = useState<TailResp | null>(null);
  const [audit, setAudit] = useState<AuditItem[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [auto, setAuto] = useState(false);

  const loadFiles = useCallback(async () => {
    const data = await api<{ items: LogFile[] }>("/api/v1/logs");
    setFiles(data.items || []);
  }, []);

  const loadTail = useCallback(
    async (path: string) => {
      if (!path) {
        setTail(null);
        return;
      }
      setBusy(true);
      try {
        const params = new URLSearchParams({
          path,
          lines: String(lines),
        });
        if (query.trim()) params.set("q", query.trim());
        const data = await api<TailResp>(`/api/v1/logs/tail?${params}`);
        setTail(data);
        setError("");
      } catch (e) {
        setError(e instanceof Error ? e.message : "error");
      } finally {
        setBusy(false);
      }
    },
    [lines, query],
  );

  const loadAudit = useCallback(async () => {
    const data = await api<{ items: AuditItem[] }>("/api/v1/audit-logs?page=1&per_page=100");
    setAudit(data.items || []);
  }, []);

  useEffect(() => {
    loadFiles().catch((e) => setError(String(e.message || e)));
  }, [loadFiles]);

  useEffect(() => {
    if (tab === "audit") {
      loadAudit().catch((e) => setError(String(e.message || e)));
    }
  }, [tab, loadAudit]);

  useEffect(() => {
    if (selected) void loadTail(selected);
  }, [selected, loadTail]);

  useEffect(() => {
    if (!auto || tab !== "files" || !selected) return;
    const id = window.setInterval(() => {
      void loadTail(selected);
    }, 5000);
    return () => window.clearInterval(id);
  }, [auto, tab, selected, loadTail]);

  const categories = useMemo(() => {
    const set = new Set(files.map((f) => f.category));
    return ["all", ...Array.from(set).sort()];
  }, [files]);

  const kindCounts = useMemo(() => {
    const counts = { all: files.length, access: 0, error: 0, other: 0 };
    for (const f of files) counts[fileKind(f)] += 1;
    return counts;
  }, [files]);

  const visibleFiles = useMemo(() => {
    return files.filter((f) => {
      if (category !== "all" && f.category !== category) return false;
      if (kind !== "all" && fileKind(f) !== kind) return false;
      return true;
    });
  }, [files, category, kind]);

  const groupedFiles = useMemo(() => {
    const groups: { id: LogKind; items: LogFile[] }[] = [
      { id: "access", items: [] },
      { id: "error", items: [] },
      { id: "other", items: [] },
    ];
    for (const f of visibleFiles) {
      const g = groups.find((x) => x.id === fileKind(f));
      g?.items.push(f);
    }
    return groups.filter((g) => g.items.length > 0);
  }, [visibleFiles]);

  useEffect(() => {
    if (selected && !visibleFiles.some((f) => f.path === selected)) {
      setSelected("");
      setTail(null);
    }
  }, [visibleFiles, selected]);

  const selectedKind: LogKind | "" = selected
    ? ((tail?.kind as LogKind) || logKindFromPath(selected))
    : "";

  const accessRows = useMemo(() => {
    if (!tail || selectedKind !== "access") return [] as AccessRow[];
    return tail.lines.map(parseAccessLine).filter((row) => {
      if (statusFilter !== "all" && statusClass(row.status) !== statusFilter) return false;
      if (methodFilter !== "all" && row.method.toUpperCase() !== methodFilter) return false;
      return true;
    });
  }, [tail, selectedKind, statusFilter, methodFilter]);

  const errorRows = useMemo(() => {
    if (!tail || selectedKind !== "error") return [] as ErrorRow[];
    return tail.lines.map(parseErrorLine).filter((row) => {
      if (levelFilter !== "all" && row.level !== levelFilter) return false;
      return true;
    });
  }, [tail, selectedKind, levelFilter]);

  const methods = useMemo(() => {
    if (!tail || selectedKind !== "access") return [] as string[];
    const set = new Set<string>();
    for (const line of tail.lines) {
      const m = parseAccessLine(line).method.toUpperCase();
      if (m) set.add(m);
    }
    return Array.from(set).sort();
  }, [tail, selectedKind]);

  const shownCount =
    selectedKind === "access" ? accessRows.length : selectedKind === "error" ? errorRows.length : tail?.lines.length || 0;

  const accessGroups = useMemo(() => {
    if (accessGroup === "status") return groupRows(accessRows, (r) => r.status || "—");
    if (accessGroup === "ip") return groupRows(accessRows, (r) => r.ip || "—");
    return [{ key: "", rows: accessRows }];
  }, [accessRows, accessGroup]);

  const errorGroups = useMemo(() => {
    if (errorGroup === "level") return groupRows(errorRows, (r) => r.level || "—");
    if (errorGroup === "client") return groupRows(errorRows, (r) => r.client || "—");
    return [{ key: "", rows: errorRows }];
  }, [errorRows, errorGroup]);

  return (
    <div className="stack">
      <div className="page-header">
        <h1 className="heading-with-help">
          {t("logs")}
          <HelpTip text={t("helpLogs")} />
        </h1>
      </div>

      <div className="row" style={{ gap: "0.35rem", flexWrap: "wrap" }}>
        <button type="button" className={tab === "files" ? undefined : "secondary"} onClick={() => setTab("files")}>
          {t("logFiles")}
        </button>
        <button type="button" className={tab === "audit" ? undefined : "secondary"} onClick={() => setTab("audit")}>
          {t("auditLogs")}
        </button>
      </div>

      {error && <div className="error">{error}</div>}

      {tab === "files" && (
        <div className="stack">
          <section className="panel stack">
            <div className="ids-list-toolbar" role="tablist" aria-label={t("logKind")}>
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                {KIND_TABS.map((k) => (
                  <button
                    key={k}
                    type="button"
                    role="tab"
                    aria-selected={kind === k}
                    className={kind === k ? undefined : "secondary"}
                    onClick={() => {
                      setKind(k);
                      setSelected("");
                      setTail(null);
                      setStatusFilter("all");
                      setMethodFilter("all");
                      setLevelFilter("all");
                    }}
                  >
                    {t(`logKind_${k}`)} ({kindCounts[k]})
                  </button>
                ))}
              </div>
            </div>

            <div className="row" style={{ flexWrap: "wrap", gap: "0.75rem", alignItems: "flex-end" }}>
              <div>
                <label htmlFor="log-cat">{t("logCategory")}</label>
                <select
                  id="log-cat"
                  value={category}
                  onChange={(e) => {
                    setCategory(e.target.value);
                    setSelected("");
                    setTail(null);
                  }}
                >
                  {categories.map((c) => (
                    <option key={c} value={c}>
                      {c === "all" ? t("all") : c}
                    </option>
                  ))}
                </select>
              </div>
              <div style={{ flex: 1, minWidth: "16rem" }}>
                <label htmlFor="log-file">{t("logFile")}</label>
                <div className="row" style={{ gap: 6, alignItems: "center", flexWrap: "nowrap" }}>
                  <select
                    id="log-file"
                    value={selected}
                    onChange={(e) => setSelected(e.target.value)}
                    disabled={visibleFiles.length === 0}
                    style={{ flex: 1, minWidth: 0 }}
                  >
                    <option value="">{t("logSelectHint")}</option>
                    {groupedFiles.map((g) => (
                      <optgroup key={g.id} label={t(`logKind_${g.id}`)}>
                        {g.items.map((f) => (
                          <option key={f.path} value={f.path}>
                            {fileKind(f) === "other"
                              ? `${f.path} (${formatSize(f.size)})`
                              : `${logHostLabel(f.path)} — ${f.path} (${formatSize(f.size)})`}
                          </option>
                        ))}
                      </optgroup>
                    ))}
                  </select>
                  <button
                    type="button"
                    className="icon-btn secondary"
                    title={t("refresh")}
                    aria-label={t("refresh")}
                    onClick={() => void loadFiles().catch((e) => setError(String(e.message || e)))}
                  >
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M21 12a9 9 0 1 1-2.64-6.36" />
                      <path d="M21 3v6h-6" />
                    </svg>
                  </button>
                </div>
              </div>
              <div>
                <label htmlFor="log-lines">{t("logLines")}</label>
                <select id="log-lines" value={lines} onChange={(e) => setLines(Number(e.target.value))}>
                  {[100, 200, 500, 1000, 2000].map((n) => (
                    <option key={n} value={n}>
                      {n}
                    </option>
                  ))}
                </select>
              </div>
              <div style={{ flex: 1, minWidth: "10rem" }}>
                <label htmlFor="log-q">{t("logFilter")}</label>
                <input
                  id="log-q"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={t("logFilterPlaceholder")}
                />
              </div>
              {selectedKind === "access" && (
                <>
                  <div>
                    <label htmlFor="log-status">{t("logStatusClass")}</label>
                    <select
                      id="log-status"
                      value={statusFilter}
                      onChange={(e) => setStatusFilter(e.target.value as (typeof STATUS_CLASSES)[number])}
                    >
                      {STATUS_CLASSES.map((s) => (
                        <option key={s} value={s}>
                          {s === "all" ? t("all") : s}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor="log-method">{t("logMethod")}</label>
                    <select id="log-method" value={methodFilter} onChange={(e) => setMethodFilter(e.target.value)}>
                      <option value="all">{t("all")}</option>
                      {methods.map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor="log-agroup">{t("logGroupBy")}</label>
                    <select
                      id="log-agroup"
                      value={accessGroup}
                      onChange={(e) => setAccessGroup(e.target.value as AccessGroup)}
                    >
                      <option value="none">{t("logGroupNone")}</option>
                      <option value="status">{t("status")}</option>
                      <option value="ip">IP</option>
                    </select>
                  </div>
                </>
              )}
              {selectedKind === "error" && (
                <>
                  <div>
                    <label htmlFor="log-level">{t("logLevel")}</label>
                    <select
                      id="log-level"
                      value={levelFilter}
                      onChange={(e) => setLevelFilter(e.target.value as (typeof ERROR_LEVELS)[number])}
                    >
                      {ERROR_LEVELS.map((lv) => (
                        <option key={lv} value={lv}>
                          {lv === "all" ? t("all") : lv}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor="log-egroup">{t("logGroupBy")}</label>
                    <select
                      id="log-egroup"
                      value={errorGroup}
                      onChange={(e) => setErrorGroup(e.target.value as ErrorGroup)}
                    >
                      <option value="none">{t("logGroupNone")}</option>
                      <option value="level">{t("logLevel")}</option>
                      <option value="client">{t("clientIp")}</option>
                    </select>
                  </div>
                </>
              )}
              <label className="check-row" style={{ marginBottom: "0.35rem" }}>
                <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
                {t("logAutoRefresh")}
              </label>
              {(selectedKind === "access" || selectedKind === "error") && (
                <label className="check-row" style={{ marginBottom: "0.35rem" }}>
                  <input type="checkbox" checked={rawView} onChange={(e) => setRawView(e.target.checked)} />
                  {t("logRawView")}
                </label>
              )}
              <button
                type="button"
                className={`icon-btn secondary${busy ? " is-spinning" : ""}`}
                title={t("logReload")}
                aria-label={t("logReload")}
                disabled={!selected || busy}
                onClick={() => void loadTail(selected)}
              >
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d="M21 12a9 9 0 1 1-2.64-6.36" />
                  <path d="M21 3v6h-6" />
                </svg>
              </button>
            </div>
            {visibleFiles.length === 0 && <p className="muted">{t("logFilesEmpty")}</p>}
          </section>

          <section className="panel stack">
            {!selected && <p className="muted">{t("logSelectHint")}</p>}
            {tail && (
              <>
                <div className="muted" style={{ fontSize: "0.82rem" }}>
                  {tail.path}
                  {tail.truncated ? ` · ${t("logTruncated")}` : ""}
                  {` · ${shownCount} ${t("logLineCount")}`}
                  {` · ${formatSize(tail.size)}`}
                  {` · ${new Date(tail.mod_time).toLocaleString()}`}
                </div>
                {rawView || selectedKind === "other" || selectedKind === "" ? (
                  <pre className="log-tail log-tail--full">
                    {(selectedKind === "access"
                      ? accessRows.map((r) => r.raw)
                      : selectedKind === "error"
                        ? errorRows.map((r) => r.raw)
                        : tail.lines
                    ).join("\n") || t("logEmptyTail")}
                  </pre>
                ) : selectedKind === "access" ? (
                  <div className="table-wrap">
                    {accessRows.length === 0 ? (
                      <p className="muted">{t("logEmptyTail")}</p>
                    ) : (
                      <table className="table log-table">
                        <thead>
                          <tr>
                            <th>{t("time")}</th>
                            <th>IP</th>
                            <th>{t("logMethod")}</th>
                            <th>{t("logPath")}</th>
                            <th>{t("status")}</th>
                            <th>{t("logBytes")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {accessGroups.map((g) => (
                            <AccessGroupRows key={g.key || "all"} groupKey={g.key} rows={g.rows} grouped={accessGroup !== "none"} />
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                ) : (
                  <div className="table-wrap">
                    {errorRows.length === 0 ? (
                      <p className="muted">{t("logEmptyTail")}</p>
                    ) : (
                      <table className="table log-table">
                        <thead>
                          <tr>
                            <th>{t("time")}</th>
                            <th>{t("logLevel")}</th>
                            <th>{t("clientIp")}</th>
                            <th>{t("logMessage")}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {errorGroups.map((g) => (
                            <ErrorGroupRows key={g.key || "all"} groupKey={g.key} rows={g.rows} grouped={errorGroup !== "none"} />
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}
              </>
            )}
          </section>
        </div>
      )}

      {tab === "audit" && (
        <section className="panel stack">
          <div className="row" style={{ justifyContent: "flex-end" }}>
            <button
              type="button"
              className="secondary"
              onClick={() => void loadAudit().catch((e) => setError(String(e.message || e)))}
            >
              {t("refresh")}
            </button>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("time")}</th>
                  <th>{t("actor")}</th>
                  <th>{t("action")}</th>
                  <th>{t("resource")}</th>
                  <th>IP</th>
                </tr>
              </thead>
              <tbody>
                {audit.length === 0 && (
                  <tr>
                    <td colSpan={5} className="muted">
                      {t("auditEmpty")}
                    </td>
                  </tr>
                )}
                {audit.map((a) => (
                  <tr key={a.id}>
                    <td>{new Date(a.created_at).toLocaleString()}</td>
                    <td>{a.actor_email || "—"}</td>
                    <td>
                      <code>{a.action}</code>
                    </td>
                    <td>
                      {a.resource_type}
                      {a.resource_id ? ` / ${a.resource_id.slice(0, 8)}` : ""}
                    </td>
                    <td>{a.ip || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}

function AccessGroupRows({ groupKey, rows, grouped }: { groupKey: string; rows: AccessRow[]; grouped: boolean }) {
  return (
    <>
      {grouped && (
        <tr className="log-group-row">
          <td colSpan={6}>
            {groupKey} · {rows.length}
          </td>
        </tr>
      )}
      {rows.map((row, i) => (
        <tr key={`${row.raw}-${i}`}>
          {row.status ? (
            <>
              <td className="log-nowrap">{row.time}</td>
              <td className="log-nowrap">{row.ip}</td>
              <td>{row.method}</td>
              <td className="log-path">{row.path}</td>
              <td>
                <span className={`log-status log-status-${statusClass(row.status)[0] || "x"}`}>{row.status}</span>
              </td>
              <td>{row.bytes}</td>
            </>
          ) : (
            <td colSpan={6} className="log-path">
              {row.raw}
            </td>
          )}
        </tr>
      ))}
    </>
  );
}

function ErrorGroupRows({ groupKey, rows, grouped }: { groupKey: string; rows: ErrorRow[]; grouped: boolean }) {
  return (
    <>
      {grouped && (
        <tr className="log-group-row">
          <td colSpan={4}>
            {groupKey} · {rows.length}
          </td>
        </tr>
      )}
      {rows.map((row, i) => (
        <tr key={`${row.raw}-${i}`}>
          {row.time ? (
            <>
              <td className="log-nowrap">{row.time}</td>
              <td>
                <span className={`log-level log-level-${row.level || "x"}`}>{row.level || "—"}</span>
              </td>
              <td className="log-nowrap">{row.client || "—"}</td>
              <td className="log-path">{row.message}</td>
            </>
          ) : (
            <td colSpan={4} className="log-path">
              {row.raw}
            </td>
          )}
        </tr>
      ))}
    </>
  );
}
