import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import HelpTip from "../components/HelpTip";

type Summary = {
  hosts_total: number;
  hosts_enabled: number;
  upstreams: number;
  members_up: number;
  members_down: number;
  certificates: number;
  certs_expiring_30d: number;
  config_status: string;
  config_version: number;
  users: number;
  generated_at: string;
};

type RequestHour = {
  t: string;
  count: number;
  s2: number;
  s3: number;
  s4: number;
  s5: number;
};

type EventHour = {
  t: string;
  waf: number;
  crowdsec: number;
};

type Stats = {
  window_hours: number;
  requests: RequestHour[];
  events: EventHour[];
  totals: {
    requests: number;
    s2: number;
    s3: number;
    s4: number;
    s5: number;
    events: number;
  };
};

function KpiIcon({ children }: { children: ReactNode }) {
  return (
    <div className="kpi-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        {children}
      </svg>
    </div>
  );
}

function hourLabel(iso: string, locale: string) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
}

function LineChart({
  labels,
  series,
}: {
  labels: string[];
  series: { name: string; color: string; values: number[] }[];
}) {
  const w = 640;
  const h = 180;
  const padL = 28;
  const padR = 8;
  const padT = 10;
  const padB = 28;
  const max = Math.max(1, ...series.flatMap((s) => s.values));
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  const n = Math.max(1, labels.length - 1);
  const x = (i: number) => padL + (i / n) * innerW;
  const y = (v: number) => padT + innerH - (v / max) * innerH;
  return (
    <svg className="dash-chart" viewBox={`0 0 ${w} ${h}`} role="img">
      <line x1={padL} y1={padT} x2={padL} y2={padT + innerH} className="dash-chart-axis" />
      <line x1={padL} y1={padT + innerH} x2={w - padR} y2={padT + innerH} className="dash-chart-axis" />
      <text x={4} y={padT + 8} className="dash-chart-tick">
        {max}
      </text>
      {series.map((s) => {
        const d = s.values.map((v, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join(" ");
        return <path key={s.name} d={d} fill="none" stroke={s.color} strokeWidth="2" />;
      })}
      {labels.map((label, i) =>
        i % 4 === 0 || i === labels.length - 1 ? (
          <text key={label + i} x={x(i)} y={h - 8} textAnchor="middle" className="dash-chart-tick">
            {label}
          </text>
        ) : null,
      )}
    </svg>
  );
}

function StatusBars({ items }: { items: { label: string; value: number; color: string }[] }) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div className="dash-bars">
      {items.map((item) => (
        <div key={item.label} className="dash-bar-row">
          <span>{item.label}</span>
          <div className="dash-bar-track">
            <div className="dash-bar-fill" style={{ width: `${(item.value / max) * 100}%`, background: item.color }} />
          </div>
          <strong>{item.value}</strong>
        </div>
      ))}
    </div>
  );
}

export default function DashboardPage() {
  const { t, i18n } = useTranslation();
  const locale = i18n.language === "tr" ? "tr-TR" : "en-GB";
  const [s, setS] = useState<Summary | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [err, setErr] = useState("");
  const [statsErr, setStatsErr] = useState("");

  useEffect(() => {
    api<Summary>("/api/v1/dashboard")
      .then(setS)
      .catch((e) => setErr(e instanceof Error ? e.message : "error"));
    api<Stats>("/api/v1/dashboard/stats")
      .then(setStats)
      .catch((e) => setStatsErr(e instanceof Error ? e.message : "error"));
  }, []);

  if (err) return <div className="error">{err}</div>;
  if (!s) return <div className="muted">{t("loading")}</div>;

  const generated = new Date(s.generated_at);
  const generatedLabel = Number.isNaN(generated.getTime())
    ? s.generated_at
    : generated.toLocaleString(locale, {
        day: "numeric",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });

  const cards: { label: string; value: string | number; hint: string; to: string; icon: ReactNode }[] = [
    {
      label: t("hosts"),
      value: `${s.hosts_enabled}/${s.hosts_total}`,
      hint: t("dashHostsHint"),
      to: "/hosts",
      icon: (
        <>
          <rect x="3" y="4" width="18" height="14" rx="2" />
          <path d="M3 9h18" />
          <path d="M8 20h8" />
        </>
      ),
    },
    {
      label: t("lbPools"),
      value: s.upstreams,
      hint: t("dashPoolsHint"),
      to: "/lb",
      icon: (
        <>
          <circle cx="6" cy="12" r="2.5" />
          <circle cx="18" cy="6" r="2.5" />
          <circle cx="18" cy="18" r="2.5" />
          <path d="M8.4 11.2 15.6 7.2" />
          <path d="M8.4 12.8 15.6 16.8" />
        </>
      ),
    },
    {
      label: t("members"),
      value: `${s.members_up}↑ ${s.members_down}↓`,
      hint: t("dashMembersHint"),
      to: "/lb",
      icon: (
        <>
          <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
          <circle cx="9" cy="7" r="3" />
          <path d="M22 21v-2a4 4 0 0 0-3-3.87" />
          <path d="M16 3.13a3 3 0 0 1 0 5.74" />
        </>
      ),
    },
    {
      label: t("ssl"),
      value: s.certificates,
      hint: t("dashCertsHint"),
      to: "/ssl",
      icon: (
        <>
          <rect x="5" y="11" width="14" height="10" rx="2" />
          <path d="M8 11V8a4 4 0 0 1 8 0v3" />
        </>
      ),
    },
  ];

  const requestLabels = (stats?.requests || []).map((p) => hourLabel(p.t, locale));
  const eventLabels = (stats?.events || []).map((p) => hourLabel(p.t, locale));

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="heading-with-help">
            {t("dashboard")}
            <HelpTip text={t("helpDashboard")} />
          </h1>
          <p className="muted">{generatedLabel}</p>
        </div>
        <Link to="/hosts">
          <button type="button">{t("createHost")}</button>
        </Link>
      </div>
      <div className="kpi-grid dash-kpis">
        {cards.map((c) => (
          <Link key={c.label} to={c.to} aria-label={c.label} className="kpi-link">
            <div className="kpi dash-kpi">
              <KpiIcon>{c.icon}</KpiIcon>
              <div>
                <div className="label">{c.label}</div>
                <div className="value">{c.value}</div>
                <div className="kpi-hint">{c.hint}</div>
              </div>
            </div>
          </Link>
        ))}
      </div>
      <section className="dash-charts">
        {statsErr && <div className="error">{statsErr}</div>}
        {!stats && !statsErr && <div className="muted">{t("loading")}</div>}
        {stats && (
          <>
            <article className="panel dash-chart-card">
              <div className="dash-chart-head">
                <h2>{t("dashReqChart")}</h2>
                <span className="muted">{t("dashLast24h")}</span>
              </div>
              <div className="dash-chart-total">{stats.totals.requests}</div>
              {stats.totals.requests === 0 ? (
                <p className="muted">{t("dashChartEmpty")}</p>
              ) : (
                <LineChart
                  labels={requestLabels}
                  series={[{ name: t("dashReqChart"), color: "var(--accent)", values: stats.requests.map((p) => p.count) }]}
                />
              )}
            </article>
            <article className="panel dash-chart-card">
              <div className="dash-chart-head">
                <h2>{t("dashStatusChart")}</h2>
                <span className="muted">{t("dashLast24h")}</span>
              </div>
              <StatusBars
                items={[
                  { label: "2xx", value: stats.totals.s2, color: "var(--ok)" },
                  { label: "3xx", value: stats.totals.s3, color: "var(--accent)" },
                  { label: "4xx", value: stats.totals.s4, color: "var(--warn)" },
                  { label: "5xx", value: stats.totals.s5, color: "var(--danger)" },
                ]}
              />
            </article>
            <article className="panel dash-chart-card dash-chart-wide">
              <div className="dash-chart-head">
                <h2>{t("dashEventChart")}</h2>
                <span className="muted">{t("dashLast24h")}</span>
              </div>
              <div className="dash-chart-total">{stats.totals.events}</div>
              <div className="dash-legend">
                <span>
                  <i style={{ background: "var(--danger)" }} /> WAF
                </span>
                <span>
                  <i style={{ background: "var(--warn)" }} /> CrowdSec
                </span>
              </div>
              {stats.totals.events === 0 ? (
                <p className="muted">{t("dashChartEmpty")}</p>
              ) : (
                <LineChart
                  labels={eventLabels}
                  series={[
                    { name: "WAF", color: "var(--danger)", values: stats.events.map((p) => p.waf) },
                    { name: "CrowdSec", color: "var(--warn)", values: stats.events.map((p) => p.crowdsec) },
                  ]}
                />
              )}
            </article>
          </>
        )}
      </section>
    </>
  );
}
