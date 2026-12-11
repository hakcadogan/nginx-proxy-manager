import { useEffect, useState } from "react";
import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, User } from "./api";
import HelpTip from "./components/HelpTip";
import LoginPage from "./pages/LoginPage";
import HostsPage from "./pages/HostsPage";
import ConfigPage from "./pages/ConfigPage";
import SSLPage from "./pages/SSLPage";
import LBPage from "./pages/LBPage";
import WAFPage from "./pages/WAFPage";
import IDSPage from "./pages/IDSPage";
import RatePage from "./pages/RatePage";
import AccessListsPage from "./pages/AccessListsPage";
import DashboardPage from "./pages/DashboardPage";
import UsersPage from "./pages/UsersPage";
import LogsPage from "./pages/LogsPage";
import FirewallPage from "./pages/FirewallPage";
import { getStoredTheme, setTheme, ThemeMode } from "./theme";

const titles: Record<string, string> = {
  "/": "dashboard",
  "/hosts": "hosts",
  "/lb": "lbPools",
  "/waf": "waf",
  "/ids": "ids",
  "/access-lists": "accessLists",
  "/rate": "rateLimits",
  "/ssl": "ssl",
  "/config": "config",
  "/logs": "logs",
  "/firewall": "firewall",
  "/users": "users",
};

const pageHelp: Record<string, string> = {
  "/": "helpDashboard",
  "/hosts": "helpHosts",
  "/lb": "helpLB",
  "/waf": "helpWaf",
  "/ids": "helpIds",
  "/access-lists": "helpAccessLists",
  "/rate": "helpRate",
  "/ssl": "helpSsl",
  "/config": "helpConfig",
  "/logs": "helpLogs",
  "/firewall": "helpFirewall",
  "/users": "helpUsers",
};

/** Return path after login; only same-origin relative paths. */
function safeLoginNext(search: string): string {
  const next = new URLSearchParams(search).get("next") || "";
  if (next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/login")) {
    return next;
  }
  return "/";
}

export default function App() {
  const { t, i18n } = useTranslation();
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [navOpen, setNavOpen] = useState(false);
  const [theme, setThemeState] = useState<ThemeMode>(() => getStoredTheme());
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    api<{ user: User }>("/api/v1/auth/me")
      .then((d) => setUser(d.user))
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  // Close drawer on route change
  useEffect(() => {
    setNavOpen(false);
  }, [location.pathname]);

  // Drawer is mobile-only; close + unlock when viewport is desktop
  useEffect(() => {
    const mq = window.matchMedia("(max-width: 860px)");
    const onChange = () => {
      if (!mq.matches) setNavOpen(false);
    };
    onChange();
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  // Escape closes drawer; lock body scroll only while mobile drawer is open
  useEffect(() => {
    if (!navOpen) return;
    const mobile = window.matchMedia("(max-width: 860px)").matches;
    if (!mobile) {
      setNavOpen(false);
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setNavOpen(false);
    };
    document.addEventListener("keydown", onKey);
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = prev;
    };
  }, [navOpen]);

  async function logout() {
    await api("/api/v1/auth/logout", { method: "POST" });
    setUser(null);
    setNavOpen(false);
    navigate("/login");
  }

  function setLang(lng: string) {
    void i18n.changeLanguage(lng);
    localStorage.setItem("nsp_lang", lng);
  }

  function onThemeChange(mode: ThemeMode) {
    setTheme(mode);
    setThemeState(mode);
  }

  if (loading) {
    return <div className="shell muted">{t("loading")}</div>;
  }

  const pageKey = titles[location.pathname] || "dashboard";
  const helpKey = pageHelp[location.pathname];

  return (
    <Routes>
      <Route
        path="/login"
        element={
          user ? (
            <Navigate to={safeLoginNext(location.search)} replace />
          ) : (
            <LoginPage onAuthed={(u) => setUser(u)} />
          )
        }
      />
      <Route
        path="/*"
        element={
          !user ? (
            <Navigate
              to={`/login?next=${encodeURIComponent(location.pathname + location.search)}`}
              replace
            />
          ) : (
            <div className={`app-frame ${navOpen ? "nav-open" : ""}`}>
              <div
                className="nav-backdrop"
                hidden={!navOpen}
                onClick={() => setNavOpen(false)}
                aria-hidden="true"
              />
              <aside className="sidebar" id="app-sidebar">
                <div className="sidebar-brand">
                  <div className="brand">NSP</div>
                  <div className="brand-sub">{t("appName")}</div>
                  <button
                    type="button"
                    className="icon-btn ghost sidebar-close"
                    aria-label={t("closeMenu")}
                    onClick={() => setNavOpen(false)}
                  >
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                      <path d="M18 6 6 18" />
                      <path d="m6 6 12 12" />
                    </svg>
                  </button>
                </div>
                <nav className="side-nav" aria-label="Main">
                  <NavLink to="/" end>
                    {t("dashboard")}
                  </NavLink>
                  <NavLink to="/hosts">{t("hosts")}</NavLink>
                  <NavLink to="/lb">{t("lbPools")}</NavLink>
                  <NavLink to="/waf">{t("waf")}</NavLink>
                  <NavLink to="/ids">{t("ids")}</NavLink>
                  <NavLink to="/access-lists">{t("accessLists")}</NavLink>
                  <NavLink to="/rate">{t("rateLimits")}</NavLink>
                  <NavLink to="/ssl">{t("ssl")}</NavLink>
                  <NavLink to="/config">{t("config")}</NavLink>
                  <NavLink to="/logs">{t("logs")}</NavLink>
                  {user.role === "admin" && <NavLink to="/firewall">{t("firewall")}</NavLink>}
                  {user.role === "admin" && <NavLink to="/users">{t("users")}</NavLink>}
                </nav>
              </aside>
              <div className="main-col">
                <header className="topbar">
                  <div className="topbar-start">
                    <button
                      type="button"
                      className="icon-btn secondary menu-toggle"
                      aria-label={t("openMenu")}
                      aria-expanded={navOpen}
                      aria-controls="app-sidebar"
                      onClick={() => setNavOpen(true)}
                    >
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
                        <path d="M4 6h16" />
                        <path d="M4 12h16" />
                        <path d="M4 18h16" />
                      </svg>
                    </button>
                    <div className="page-title heading-with-help">
                      {t(pageKey)}
                      {helpKey ? <HelpTip text={t(helpKey)} placement="below" /> : null}
                    </div>
                  </div>
                  <div className="topbar-actions">
                    <select
                      className="topbar-lang"
                      value={i18n.language.startsWith("tr") ? "tr" : "en"}
                      onChange={(e) => setLang(e.target.value)}
                      aria-label={t("language")}
                      title={t("language")}
                    >
                      <option value="tr">TR</option>
                      <option value="en">EN</option>
                    </select>
                    <button
                      type="button"
                      className="icon-btn secondary"
                      title={t("themeToggle")}
                      aria-label={t("themeToggle")}
                      onClick={() => onThemeChange(theme === "dark" ? "light" : "dark")}
                    >
                      {theme === "dark" ? (
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                          <circle cx="12" cy="12" r="4" />
                          <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
                        </svg>
                      ) : (
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                          <path d="M21 14.5A8.5 8.5 0 1 1 9.5 3a7 7 0 0 0 11.5 11.5z" />
                        </svg>
                      )}
                    </button>
                    <div className="topbar-user" title={user.email}>
                      <span className="topbar-avatar" aria-hidden="true">
                        {(user.email || user.role || "?").charAt(0).toUpperCase()}
                      </span>
                      <span className="topbar-user-text">
                        {(user.email.split("@")[0] || user.email)}
                        <span className="muted"> · {user.role}</span>
                      </span>
                    </div>
                    <button
                      type="button"
                      className="icon-btn secondary"
                      title={t("logout")}
                      aria-label={t("logout")}
                      onClick={() => void logout()}
                    >
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
                        <path d="M16 17l5-5-5-5" />
                        <path d="M21 12H9" />
                      </svg>
                    </button>
                  </div>
                </header>
                <main className="content">
                  <Routes>
                    <Route path="/" element={<DashboardPage />} />
                    <Route path="/hosts" element={<HostsPage />} />
                    <Route path="/lb" element={<LBPage />} />
                    <Route path="/waf" element={<WAFPage />} />
                    <Route path="/ids" element={<IDSPage />} />
                    <Route path="/access-lists" element={<AccessListsPage />} />
                    <Route path="/rate" element={<RatePage />} />
                    <Route path="/ssl" element={<SSLPage />} />
                    <Route path="/config" element={<ConfigPage />} />
                    <Route path="/logs" element={<LogsPage />} />
                    <Route path="/firewall" element={<FirewallPage />} />
                    <Route path="/users" element={<UsersPage currentUser={user} />} />
                  </Routes>
                </main>
              </div>
            </div>
          )
        }
      />
    </Routes>
  );
}
