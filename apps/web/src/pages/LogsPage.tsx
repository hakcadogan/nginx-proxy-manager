import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import HelpTip from "../components/HelpTip";

type LogFile = {
  path: string;
  category: string;
  name: string;
  size: number;
  mod_time: string;
};

type TailResp = {
  path: string;
  category: string;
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

function formatSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

export default function LogsPage() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<TabId>("files");
  const [files, setFiles] = useState<LogFile[]>([]);
  const [category, setCategory] = useState("all");
  const [selected, setSelected] = useState("");
  const [lines, setLines] = useState(200);
  const [query, setQuery] = useState("");
  const [tail, setTail] = useState<TailResp | null>(null);
  const [audit, setAudit] = useState<AuditItem[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [auto, setAuto] = useState(false);

  const loadFiles = useCallback(async () => {
    const data = await api<{ items: LogFile[] }>("/api/v1/logs");
    setFiles(data.items || []);
  }, []);

  const loadTail = useCallback(async (path: string) => {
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
  }, [lines, query]);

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

  const visibleFiles = useMemo(() => {
    if (category === "all") return files;
    return files.filter((f) => f.category === category);
  }, [files, category]);

  useEffect(() => {
    if (selected && !visibleFiles.some((f) => f.path === selected)) {
      setSelected("");
      setTail(null);
    }
  }, [visibleFiles, selected]);

  return (
    <div className="stack">
      <div className="page-header">
        <h1 className="heading-with-help">
          {t("logs")}
          <HelpTip text={t("helpLogs")} />
        </h1>
      </div>

      <div className="row" style={{ gap: "0.35rem", flexWrap: "wrap" }}>
        <button
          type="button"
          className={tab === "files" ? undefined : "secondary"}
          onClick={() => setTab("files")}
        >
          {t("logFiles")}
        </button>
        <button
          type="button"
          className={tab === "audit" ? undefined : "secondary"}
          onClick={() => setTab("audit")}
        >
          {t("auditLogs")}
        </button>
      </div>

      {error && <div className="error">{error}</div>}

      {tab === "files" && (
        <div className="stack">
          <section className="panel stack">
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
                    {visibleFiles.map((f) => (
                      <option key={f.path} value={f.path}>
                        {`${f.path} (${formatSize(f.size)})`}
                      </option>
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
                <select
                  id="log-lines"
                  value={lines}
                  onChange={(e) => setLines(Number(e.target.value))}
                >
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
              <label className="check-row" style={{ marginBottom: "0.35rem" }}>
                <input
                  type="checkbox"
                  checked={auto}
                  onChange={(e) => setAuto(e.target.checked)}
                />
                {t("logAutoRefresh")}
              </label>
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
                  {` · ${tail.lines.length} ${t("logLineCount")}`}
                  {` · ${formatSize(tail.size)}`}
                  {` · ${new Date(tail.mod_time).toLocaleString()}`}
                </div>
                <pre className="log-tail log-tail--full">{tail.lines.join("\n") || t("logEmptyTail")}</pre>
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
