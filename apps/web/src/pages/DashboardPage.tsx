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

function KpiIcon({ children }: { children: ReactNode }) {
  return (
    <div className="kpi-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        {children}
      </svg>
    </div>
  );
}

export default function DashboardPage() {
  const { t, i18n } = useTranslation();
  const [s, setS] = useState<Summary | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api<Summary>("/api/v1/dashboard")
      .then(setS)
      .catch((e) => setErr(e instanceof Error ? e.message : "error"));
  }, []);

  if (err) return <div className="error">{err}</div>;
  if (!s) return <div className="muted">{t("loading")}</div>;

  const generated = new Date(s.generated_at);
  const generatedLabel = Number.isNaN(generated.getTime())
    ? s.generated_at
    : generated.toLocaleString(i18n.language === "tr" ? "tr-TR" : "en-GB", {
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
      <section className="panel dash-status">
        <div>
          <div className="label">{t("users")}</div>
          <div className="value">{s.users}</div>
        </div>
        <div>
          <div className="label">{t("dashHealth")}</div>
          <div className="dash-health">
            <span className={`status-pill ${s.members_down > 0 ? "expired" : "in-use"}`}>
              <span className="dot" aria-hidden />
              {s.members_down > 0 ? t("dashMembersDown", { count: s.members_down }) : t("dashMembersOk")}
            </span>
          </div>
        </div>
      </section>
    </>
  );
}
