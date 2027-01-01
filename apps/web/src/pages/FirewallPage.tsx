import { FormEvent, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import HelpTip from "../components/HelpTip";

type Status = {
  configured?: boolean;
  reachable?: boolean;
  active?: boolean;
  nsp_active?: boolean;
  docker_user_active?: boolean;
  agent_build?: string;
  backend?: string;
  detail?: string;
};

type IPGroup = { id: string; name: string; description: string; members: string[] };
type PortGroup = { id: string; name: string; description: string; protocol: string; ports: string[] };
type FWRule = {
  id: string;
  name: string;
  enabled: boolean;
  priority: number;
  action: string;
  direction: string;
  protocol: string;
  source_kind: string;
  source_value: string;
  source_group_id?: string | null;
  dest_kind: string;
  dest_value: string;
  dest_group_id?: string | null;
  port_kind: string;
  port_value: string;
  port_group_id?: string | null;
  sport_kind: string;
  sport_value: string;
  sport_group_id?: string | null;
  interface: string;
  comment: string;
  imported_raw?: string;
  protected?: boolean;
};

type Tab = "rules" | "ip" | "ports";
type RuleForm = Omit<FWRule, "id">;

const emptyRule = (): RuleForm => ({
  name: "",
  enabled: true,
  priority: 100,
  action: "accept",
  direction: "in",
  protocol: "tcp",
  source_kind: "any",
  source_value: "",
  source_group_id: null,
  dest_kind: "any",
  dest_value: "",
  dest_group_id: null,
  port_kind: "any",
  port_value: "",
  port_group_id: null,
  sport_kind: "any",
  sport_value: "",
  sport_group_id: null,
  interface: "",
  comment: "",
  imported_raw: "",
});

function addrLabel(kind: string, value: string, groupId: string | null | undefined, groups: IPGroup[]) {
  if (kind === "group") return groups.find((g) => g.id === groupId)?.name || "group";
  if (kind === "cidr") return value || "*";
  return "*";
}

function portLabel(kind: string, value: string, groupId: string | null | undefined, groups: PortGroup[]) {
  if (kind === "group") return groups.find((g) => g.id === groupId)?.name || "group";
  if (kind === "port") return value || "*";
  return "*";
}

function ruleToForm(r: FWRule): RuleForm {
  return {
    name: r.name || "",
    enabled: r.enabled,
    priority: r.priority,
    action: r.action,
    direction: r.direction,
    protocol: r.protocol,
    source_kind: r.source_kind || "any",
    source_value: r.source_value || "",
    source_group_id: r.source_group_id || null,
    dest_kind: r.dest_kind || "any",
    dest_value: r.dest_value || "",
    dest_group_id: r.dest_group_id || null,
    port_kind: r.port_kind || "any",
    port_value: r.port_value || "",
    port_group_id: r.port_group_id || null,
    sport_kind: r.sport_kind || "any",
    sport_value: r.sport_value || "",
    sport_group_id: r.sport_group_id || null,
    interface: r.interface || "",
    comment: r.comment || "",
    imported_raw: r.imported_raw || "",
  };
}

export default function FirewallPage() {
  const { t } = useTranslation();
  const [params] = useSearchParams();
  const [tab, setTab] = useState<Tab>("rules");
  const [status, setStatus] = useState<Status | null>(null);
  const [rules, setRules] = useState<FWRule[]>([]);
  const [ipGroups, setIPGroups] = useState<IPGroup[]>([]);
  const [portGroups, setPortGroups] = useState<PortGroup[]>([]);
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");
  const [mgmtCIDRs, setMgmtCIDRs] = useState("");
  const [sshPort, setSshPort] = useState("22");
  const [ruleForm, setRuleForm] = useState(emptyRule());
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const ruleEditorRef = useRef<HTMLElement>(null);
  const [ipName, setIPName] = useState("");
  const [ipMembers, setIPMembers] = useState("");
  const [portName, setPortName] = useState("");
  const [portProto, setPortProto] = useState("tcp");
  const [portMembers, setPortMembers] = useState("");

  useEffect(() => {
    if (params.get("draft") !== "1") return;
    const source = params.get("source") || "";
    const action = params.get("action") || "drop";
    const direction = params.get("direction") || "in";
    setTab("rules");
    setEditingRuleId(null);
    setRuleForm({
      ...emptyRule(),
      name: params.get("name") || "",
      action: action === "accept" || action === "reject" || action === "drop" ? action : "drop",
      direction: direction === "out" || direction === "forward" || direction === "in" ? direction : "in",
      source_kind: source ? "cidr" : "any",
      source_value: source,
    });
  }, [params]);

  function parseMgmtList(raw: string): string[] {
    return raw
      .split(/[,;\s]+/)
      .map((x) => x.trim())
      .filter(Boolean);
  }

  async function refresh() {
    const [st, r, ig, pg, settings] = await Promise.all([
      api<Status>("/api/v1/firewall/status"),
      api<{ items: FWRule[] }>("/api/v1/firewall/rules"),
      api<{ items: IPGroup[] }>("/api/v1/firewall/ip-groups"),
      api<{ items: PortGroup[] }>("/api/v1/firewall/port-groups"),
      api<{ management_cidrs?: string[]; management_ssh_port?: string }>("/api/v1/firewall/settings"),
    ]);
    setStatus(st);
    setRules(r.items || []);
    setIPGroups(ig.items || []);
    setPortGroups(pg.items || []);
    setMgmtCIDRs((settings.management_cidrs || []).join(", "));
    setSshPort(settings.management_ssh_port || "22");
  }

  async function saveSettings() {
    setError("");
    setOk("");
    try {
      const saved = await api<{ management_cidrs: string[]; management_ssh_port: string }>(
        "/api/v1/firewall/settings",
        {
          method: "PUT",
          body: JSON.stringify({
            management_cidrs: parseMgmtList(mgmtCIDRs),
            management_ssh_port: sshPort || "22",
          }),
        },
      );
      setMgmtCIDRs((saved.management_cidrs || []).join(", "));
      setSshPort(saved.management_ssh_port || "22");
      setOk(t("fwSettingsSaved"));
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    }
  }

  useEffect(() => {
    refresh().catch((e) => setError(String(e.message || e)));
  }, []);

  async function importLive() {
    setError("");
    setOk("");
    try {
      const res = await api<{ imported: number; backend: string }>("/api/v1/firewall/import", {
        method: "POST",
        body: "{}",
      });
      setOk(t("fwImported", { count: res.imported, backend: res.backend }));
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    }
  }

  async function apply(validateOnly: boolean) {
    setError("");
    setOk("");
    try {
      const path = validateOnly ? "/api/v1/firewall/validate" : "/api/v1/firewall/apply";
      const body = {
        management_cidrs: parseMgmtList(mgmtCIDRs),
        management_ssh_port: sshPort || "22",
      };
      const res = await api<Record<string, unknown>>(path, {
        method: "POST",
        body: JSON.stringify(body),
      });
      setOk(validateOnly ? t("fwValidated") : t("fwApplied", { backend: String(res.backend || "") }));
      if (!validateOnly) await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    }
  }

  async function rollback() {
    setError("");
    setOk("");
    try {
      await api("/api/v1/firewall/rollback", { method: "POST", body: "{}" });
      setOk(t("fwRolledBack"));
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    }
  }

  function mgmtBody() {
    return JSON.stringify({
      management_cidrs: parseMgmtList(mgmtCIDRs),
      management_ssh_port: sshPort || "22",
    });
  }

  async function lifecycle(action: "stop" | "start" | "restart" | "reload") {
    setError("");
    setOk("");
    try {
      await api(`/api/v1/firewall/${action}`, {
        method: "POST",
        body: action === "stop" ? "{}" : mgmtBody(),
      });
      setOk(t(`fwLifecycle_${action}`));
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    }
  }

  function rulePayload(form: RuleForm) {
    return {
      ...form,
      source_group_id: form.source_kind === "group" && form.source_group_id ? form.source_group_id : null,
      dest_group_id: form.dest_kind === "group" && form.dest_group_id ? form.dest_group_id : null,
      port_group_id: form.port_kind === "group" && form.port_group_id ? form.port_group_id : null,
      sport_group_id: form.sport_kind === "group" && form.sport_group_id ? form.sport_group_id : null,
    };
  }

  function startEditRule(r: FWRule) {
    setEditingRuleId(r.id);
    setRuleForm(ruleToForm(r));
    setError("");
    setOk("");
    setTab("rules");
  }

  useEffect(() => {
    if (!editingRuleId) return;
    ruleEditorRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    const name = document.getElementById("rn");
    if (name instanceof HTMLInputElement) name.focus({ preventScroll: true });
  }, [editingRuleId]);

  function cancelEditRule() {
    setEditingRuleId(null);
    setRuleForm(emptyRule());
  }

  async function saveRule(e: FormEvent) {
    e.preventDefault();
    setError("");
    setOk("");
    try {
      const body = rulePayload(ruleForm);
      if (editingRuleId) {
        await api(`/api/v1/firewall/rules/${editingRuleId}`, {
          method: "PATCH",
          body: JSON.stringify(body),
        });
      } else {
        await api("/api/v1/firewall/rules", {
          method: "POST",
          body: JSON.stringify(body),
        });
      }
      setEditingRuleId(null);
      setRuleForm(emptyRule());
      setOk(t("fwSavedNeedApply"));
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  async function deleteRule(id: string) {
    setError("");
    setOk("");
    try {
      await api(`/api/v1/firewall/rules/${id}`, { method: "DELETE" });
      if (editingRuleId === id) {
        cancelEditRule();
      }
      setOk(t("fwSavedNeedApply"));
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    }
  }

  async function moveRule(id: string, delta: -1 | 1) {
    setError("");
    setOk("");
    const sorted = [...rules].sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name));
    const i = sorted.findIndex((r) => r.id === id);
    const j = i + delta;
    if (i < 0 || j < 0 || j >= sorted.length) {
      return;
    }
    const a = sorted[i];
    const b = sorted[j];
    let pA = a.priority;
    let pB = b.priority;
    if (pA === pB) {
      pA = (i + 1) * 10;
      pB = (j + 1) * 10;
    }
    try {
      await Promise.all([
        api(`/api/v1/firewall/rules/${a.id}`, {
          method: "PATCH",
          body: JSON.stringify(rulePayload({ ...ruleToForm(a), priority: pB })),
        }),
        api(`/api/v1/firewall/rules/${b.id}`, {
          method: "PATCH",
          body: JSON.stringify(rulePayload({ ...ruleToForm(b), priority: pA })),
        }),
      ]);
      if (editingRuleId === a.id) {
        setRuleForm((f) => ({ ...f, priority: pB }));
      } else if (editingRuleId === b.id) {
        setRuleForm((f) => ({ ...f, priority: pA }));
      }
      setOk(t("fwSavedNeedApply"));
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    }
  }

  async function saveIP(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      await api("/api/v1/firewall/ip-groups", {
        method: "POST",
        body: JSON.stringify({
          name: ipName.trim(),
          description: "",
          members: ipMembers.split(/[,;\s]+/).map((x) => x.trim()).filter(Boolean),
        }),
      });
      setIPName("");
      setIPMembers("");
      setOk(t("savedOk"));
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  async function deleteIP(id: string) {
    try {
      await api(`/api/v1/firewall/ip-groups/${id}`, { method: "DELETE" });
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    }
  }

  async function savePort(e: FormEvent) {
    e.preventDefault();
    setError("");
    try {
      await api("/api/v1/firewall/port-groups", {
        method: "POST",
        body: JSON.stringify({
          name: portName.trim(),
          protocol: portProto,
          description: "",
          ports: portMembers.split(/[,;\s]+/).map((x) => x.trim()).filter(Boolean),
        }),
      });
      setPortName("");
      setPortMembers("");
      setOk(t("savedOk"));
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  async function deletePort(id: string) {
    try {
      await api(`/api/v1/firewall/port-groups/${id}`, { method: "DELETE" });
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "error");
    }
  }

  const statusTone = (() => {
    if (!status) return { cls: "off", label: t("loading") };
    if (!status.configured) return { cls: "warn", label: t("fwNotConfigured") };
    if (status.reachable === false || /401|unauthorized|unreach|error|fail/i.test(status.detail || "")) {
      return { cls: "danger", label: status.detail || t("fwInactive") };
    }
    if (status.nsp_active) return { cls: "ok", label: t("fwNspOn") };
    if (status.active) return { cls: "warn", label: t("fwNspOff") };
    return { cls: "off", label: t("fwInactive") };
  })();

  return (
    <div className="stack">
      <div className="page-header">
        <h1 className="heading-with-help">
          {t("firewall")}
          <HelpTip text={t("helpFirewall")} />
        </h1>
      </div>

      <section className="panel stack">
        <h2 className="fw-status-heading">
          {t("fwStatus")}
          <span className={`status-pill ${statusTone.cls}`} title={statusTone.label} aria-label={statusTone.label}>
            <span className="dot" aria-hidden />
          </span>
        </h2>
        <p className="muted" style={{ margin: 0 }}>
          {status
            ? `${status.configured ? t("fwConfigured") : t("fwNotConfigured")} · ${status.backend || "—"} · ${
                status.active ? t("fwActive") : t("fwInactive")
              } · ${status.nsp_active ? t("fwNspOn") : t("fwNspOff")} · ${
                status.docker_user_active ? t("fwDockerUserOn") : t("fwDockerUserOff")
              }${status.agent_build ? ` · ${status.agent_build}` : ""}${status.detail ? ` · ${status.detail}` : ""}`
            : t("loading")}
        </p>
        {status && !status.configured && (
          <div className="callout">
            <p style={{ margin: "0 0 0.5rem" }}>{t("fwInstallHint")}</p>
            <pre className="code-block" style={{ margin: 0, whiteSpace: "pre-wrap" }}>
              {t("fwInstallCmd")}
            </pre>
          </div>
        )}
        {status && status.configured && status.reachable !== false && !status.nsp_active && (
          <div className="callout warn">
            <p style={{ margin: 0 }}>{t("fwNspInactiveHint")}</p>
          </div>
        )}
        {status && status.configured && status.nsp_active && status.docker_user_active === false && (
          <div className="callout warn">
            <p style={{ margin: "0 0 0.5rem" }}>{t("fwDockerUserHint")}</p>
            <pre className="code-block" style={{ margin: 0, whiteSpace: "pre-wrap" }}>
              {t("fwInstallCmd")}
            </pre>
          </div>
        )}
        <div className="row" style={{ flexWrap: "wrap", gap: "0.65rem", alignItems: "flex-end" }}>
          <div style={{ flex: 1, minWidth: "12rem" }}>
            <label htmlFor="mgmt">{t("fwMgmtCIDRs")}</label>
            <input
              id="mgmt"
              value={mgmtCIDRs}
              onChange={(e) => setMgmtCIDRs(e.target.value)}
              placeholder="37.9.203.228/32, 203.0.113.10/32"
            />
            <p className="field-hint">{t("fwMgmtCIDRsHint")}</p>
          </div>
          <div>
            <label htmlFor="ssh">{t("fwSSHPort")}</label>
            <input id="ssh" value={sshPort} onChange={(e) => setSshPort(e.target.value)} style={{ width: "5rem" }} />
          </div>
          <button type="button" className="secondary" onClick={() => void saveSettings()}>
            {t("fwSaveSettings")}
          </button>
          <button type="button" className="secondary" onClick={() => void importLive()}>
            {t("fwImport")}
          </button>
          <button type="button" className="secondary" onClick={() => void apply(true)}>
            {t("validate")}
          </button>
          <button type="button" onClick={() => void apply(false)}>
            {t("apply")}
          </button>
          <button type="button" className="secondary" onClick={() => void rollback()}>
            {t("rollback")}
          </button>
        </div>
        <div className="action-icons fw-lifecycle" role="group" aria-label={t("fwLifecycleGroup")}>
          <button
            type="button"
            className="icon-btn secondary tone-stop"
            title={t("fwStop")}
            aria-label={t("fwStop")}
            onClick={() => void lifecycle("stop")}
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <rect x="6" y="6" width="12" height="12" rx="1" />
            </svg>
          </button>
          <button
            type="button"
            className="icon-btn secondary tone-start"
            title={t("fwStart")}
            aria-label={t("fwStart")}
            onClick={() => void lifecycle("start")}
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M8 5v14l11-7Z" />
            </svg>
          </button>
          <button
            type="button"
            className="icon-btn secondary tone-restart"
            title={t("fwRestart")}
            aria-label={t("fwRestart")}
            onClick={() => void lifecycle("restart")}
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M3 12a9 9 0 1 0 3-6.7" />
              <path d="M3 4v5h5" />
              <path d="M12 8v4l3 2" />
            </svg>
          </button>
          <button
            type="button"
            className="icon-btn secondary tone-reload"
            title={t("fwReload")}
            aria-label={t("fwReload")}
            onClick={() => void lifecycle("reload")}
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M21 12a9 9 0 1 1-2.64-6.36" />
              <path d="M21 3v6h-6" />
            </svg>
          </button>
        </div>
        <p className="field-hint">{t("fwImportHint")}</p>
        <p className="field-hint">{t("fwApplyHint")}</p>
        <p className="field-hint">{t("fwLifecycleHint")}</p>
      </section>

      {error && <div className="error">{error}</div>}
      {ok && <div className="ok">{ok}</div>}

      <div className="row" style={{ gap: "0.35rem" }}>
        {(["rules", "ip", "ports"] as Tab[]).map((id) => (
          <button
            key={id}
            type="button"
            className={tab === id ? undefined : "secondary"}
            onClick={() => setTab(id)}
          >
            {id === "rules" ? t("fwRules") : id === "ip" ? t("fwIPGroups") : t("fwPortGroups")}
          </button>
        ))}
      </div>

      {tab === "rules" && (
        <div className="stack">
          <section className="panel stack" ref={ruleEditorRef} id="fw-rule-editor">
            <h2 style={{ margin: 0 }}>{editingRuleId ? t("fwEditRule") : t("fwAddRule")}</h2>
            {editingRuleId && <p className="field-hint">{t("fwEditingRuleHint")}</p>}
            {editingRuleId && rules.find((x) => x.id === editingRuleId)?.protected && (
              <p className="field-hint">{t("fwProtectedAgentHint")}</p>
            )}
            <form className="stack" onSubmit={(e) => void saveRule(e)}>
              <div>
                <label htmlFor="rn">{t("name")}</label>
                <input id="rn" value={ruleForm.name} onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })} />
              </div>
              <div className="fw-rule-row">
                <div>
                  <label htmlFor="ra">{t("fwAction")}</label>
                  <select id="ra" value={ruleForm.action} onChange={(e) => setRuleForm({ ...ruleForm, action: e.target.value })}>
                    <option value="accept">accept</option>
                    <option value="drop">drop</option>
                    <option value="reject">reject</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="rd">{t("fwDirection")}</label>
                  <select id="rd" value={ruleForm.direction} onChange={(e) => setRuleForm({ ...ruleForm, direction: e.target.value })}>
                    <option value="in">in</option>
                    <option value="out">out</option>
                    <option value="forward">forward</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="rp">{t("fwProtocol")}</label>
                  <select id="rp" value={ruleForm.protocol} onChange={(e) => setRuleForm({ ...ruleForm, protocol: e.target.value })}>
                    <option value="any">any</option>
                    <option value="tcp">tcp</option>
                    <option value="udp">udp</option>
                    <option value="icmp">icmp</option>
                  </select>
                </div>
                <div className="fw-rule-narrow">
                  <label htmlFor="rpri">{t("fwPriority")}</label>
                  <input
                    id="rpri"
                    type="number"
                    value={ruleForm.priority}
                    onChange={(e) => setRuleForm({ ...ruleForm, priority: Number(e.target.value) })}
                  />
                </div>
              </div>
              <div className="fw-rule-row">
                <div>
                  <label htmlFor="rsk">{t("fwSource")}</label>
                  <select
                    id="rsk"
                    value={ruleForm.source_kind}
                    onChange={(e) => setRuleForm({ ...ruleForm, source_kind: e.target.value })}
                  >
                    <option value="any">{t("all")}</option>
                    <option value="cidr">CIDR</option>
                    <option value="group">{t("fwIPGroups")}</option>
                  </select>
                </div>
                {ruleForm.source_kind === "cidr" && (
                  <div className="fw-rule-grow">
                    <label htmlFor="rsv">CIDR</label>
                    <input id="rsv" value={ruleForm.source_value} onChange={(e) => setRuleForm({ ...ruleForm, source_value: e.target.value })} />
                  </div>
                )}
                {ruleForm.source_kind === "group" && (
                  <div className="fw-rule-grow">
                    <label htmlFor="rsg">{t("fwIPGroups")}</label>
                    <select
                      id="rsg"
                      value={ruleForm.source_group_id || ""}
                      onChange={(e) => setRuleForm({ ...ruleForm, source_group_id: e.target.value || null })}
                    >
                      <option value="">—</option>
                      {ipGroups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                <div>
                  <label htmlFor="rdk">{t("fwDest")}</label>
                  <select
                    id="rdk"
                    value={ruleForm.dest_kind}
                    onChange={(e) => setRuleForm({ ...ruleForm, dest_kind: e.target.value })}
                  >
                    <option value="any">{t("all")}</option>
                    <option value="cidr">CIDR</option>
                    <option value="group">{t("fwIPGroups")}</option>
                  </select>
                </div>
                {ruleForm.dest_kind === "cidr" && (
                  <div className="fw-rule-grow">
                    <label htmlFor="rdv">CIDR</label>
                    <input id="rdv" value={ruleForm.dest_value} onChange={(e) => setRuleForm({ ...ruleForm, dest_value: e.target.value })} />
                  </div>
                )}
                {ruleForm.dest_kind === "group" && (
                  <div className="fw-rule-grow">
                    <label htmlFor="rdg">{t("fwIPGroups")}</label>
                    <select
                      id="rdg"
                      value={ruleForm.dest_group_id || ""}
                      onChange={(e) => setRuleForm({ ...ruleForm, dest_group_id: e.target.value || null })}
                    >
                      <option value="">—</option>
                      {ipGroups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                <div>
                  <label htmlFor="rspk">{t("fwSourcePort")}</label>
                  <select id="rspk" value={ruleForm.sport_kind} onChange={(e) => setRuleForm({ ...ruleForm, sport_kind: e.target.value })}>
                    <option value="any">{t("all")}</option>
                    <option value="port">{t("fwSourcePort")}</option>
                    <option value="group">{t("fwPortGroups")}</option>
                  </select>
                </div>
                {ruleForm.sport_kind === "port" && (
                  <div className="fw-rule-narrow">
                    <label htmlFor="rspv">{t("fwSourcePort")}</label>
                    <input id="rspv" value={ruleForm.sport_value} onChange={(e) => setRuleForm({ ...ruleForm, sport_value: e.target.value })} />
                  </div>
                )}
                {ruleForm.sport_kind === "group" && (
                  <div className="fw-rule-grow">
                    <label htmlFor="rspg">{t("fwPortGroups")}</label>
                    <select
                      id="rspg"
                      value={ruleForm.sport_group_id || ""}
                      onChange={(e) => setRuleForm({ ...ruleForm, sport_group_id: e.target.value || null })}
                    >
                      <option value="">—</option>
                      {portGroups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                <div>
                  <label htmlFor="rpk">{t("fwDestPort")}</label>
                  <select id="rpk" value={ruleForm.port_kind} onChange={(e) => setRuleForm({ ...ruleForm, port_kind: e.target.value })}>
                    <option value="any">{t("all")}</option>
                    <option value="port">{t("fwDestPort")}</option>
                    <option value="group">{t("fwPortGroups")}</option>
                  </select>
                </div>
                {ruleForm.port_kind === "port" && (
                  <div className="fw-rule-narrow">
                    <label htmlFor="rpv">{t("fwDestPort")}</label>
                    <input id="rpv" value={ruleForm.port_value} onChange={(e) => setRuleForm({ ...ruleForm, port_value: e.target.value })} />
                  </div>
                )}
                {ruleForm.port_kind === "group" && (
                  <div className="fw-rule-grow">
                    <label htmlFor="rpg">{t("fwPortGroups")}</label>
                    <select
                      id="rpg"
                      value={ruleForm.port_group_id || ""}
                      onChange={(e) => setRuleForm({ ...ruleForm, port_group_id: e.target.value || null })}
                    >
                      <option value="">—</option>
                      {portGroups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                <label className="check-row fw-rule-check">
                  <input
                    type="checkbox"
                    checked={ruleForm.enabled}
                    onChange={(e) => setRuleForm({ ...ruleForm, enabled: e.target.checked })}
                  />
                  {t("enabled")}
                </label>
                <button type="submit">{t("save")}</button>
                {editingRuleId && (
                  <button type="button" className="ghost" onClick={cancelEditRule}>
                    {t("cancel")}
                  </button>
                )}
              </div>
            </form>
          </section>
          <section className="panel stack">
            <h2 style={{ margin: 0 }}>{t("fwRules")}</h2>
            <p className="field-hint">{t("fwRuleOrderHint")}</p>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>{t("fwPriority")}</th>
                    <th>{t("name")}</th>
                    <th>{t("fwAction")}</th>
                    <th>{t("fwSource")}</th>
                    <th>{t("fwDest")}</th>
                    <th>{t("fwSourcePort")}</th>
                    <th>{t("fwDestPort")}</th>
                    <th>{t("actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.length === 0 && (
                    <tr>
                      <td colSpan={8} className="muted">
                        {t("fwRulesEmpty")}
                      </td>
                    </tr>
                  )}
                  {rules.map((r, idx) => (
                    <tr
                      key={r.id}
                      className={[editingRuleId === r.id ? "fw-rule-editing" : "", !r.enabled ? "fw-rule-off" : ""]
                        .filter(Boolean)
                        .join(" ") || undefined}
                    >
                      <td>{r.priority}</td>
                      <td>
                        {r.name || "—"} {!r.enabled && <span className="fw-rule-off-label">({t("disabled")})</span>}
                      </td>
                      <td>
                        <code>{r.action}</code>/{r.direction}/{r.protocol}
                      </td>
                      <td>{addrLabel(r.source_kind, r.source_value, r.source_group_id, ipGroups)}</td>
                      <td>{addrLabel(r.dest_kind, r.dest_value, r.dest_group_id, ipGroups)}</td>
                      <td>{portLabel(r.sport_kind, r.sport_value, r.sport_group_id, portGroups)}</td>
                      <td>{portLabel(r.port_kind, r.port_value, r.port_group_id, portGroups)}</td>
                      <td>
                        <div className="table-actions">
                          <button
                            type="button"
                            className="ghost"
                            disabled={idx === 0}
                            title={t("fwMoveUp")}
                            aria-label={t("fwMoveUp")}
                            onClick={() => void moveRule(r.id, -1)}
                          >
                            ↑
                          </button>
                          <button
                            type="button"
                            className="ghost"
                            disabled={idx === rules.length - 1}
                            title={t("fwMoveDown")}
                            aria-label={t("fwMoveDown")}
                            onClick={() => void moveRule(r.id, 1)}
                          >
                            ↓
                          </button>
                          <button type="button" className="ghost" onClick={() => startEditRule(r)}>
                            {t("edit")}
                          </button>
                          {!r.protected && (
                            <button type="button" className="ghost" onClick={() => void deleteRule(r.id)}>
                              {t("delete")}
                            </button>
                          )}
                          {r.protected && (
                            <span className="muted" title={t("fwProtectedAgentHint")}>
                              {t("fwProtected")}
                            </span>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {tab === "ip" && (
        <div className="grid two">
          <section className="panel stack">
            <form className="stack" onSubmit={(e) => void saveIP(e)}>
              <div>
                <label htmlFor="ipn">{t("name")}</label>
                <input id="ipn" value={ipName} onChange={(e) => setIPName(e.target.value)} required />
              </div>
              <div>
                <label htmlFor="ipm">{t("fwMembers")}</label>
                <textarea id="ipm" rows={4} value={ipMembers} onChange={(e) => setIPMembers(e.target.value)} />
                <p className="field-hint">{t("fwMembersHint")}</p>
              </div>
              <button type="submit">{t("save")}</button>
            </form>
          </section>
          <section className="panel stack">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("name")}</th>
                  <th>{t("fwMembers")}</th>
                  <th>{t("actions")}</th>
                </tr>
              </thead>
              <tbody>
                {ipGroups.map((g) => (
                  <tr key={g.id}>
                    <td>{g.name}</td>
                    <td>
                      <code>{(g.members || []).join(", ")}</code>
                    </td>
                    <td>
                      <button type="button" className="ghost" onClick={() => void deleteIP(g.id)}>
                        {t("delete")}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>
      )}

      {tab === "ports" && (
        <div className="grid two">
          <section className="panel stack">
            <form className="stack" onSubmit={(e) => void savePort(e)}>
              <div>
                <label htmlFor="pn">{t("name")}</label>
                <input id="pn" value={portName} onChange={(e) => setPortName(e.target.value)} required />
              </div>
              <div>
                <label htmlFor="pp">{t("fwProtocol")}</label>
                <select id="pp" value={portProto} onChange={(e) => setPortProto(e.target.value)}>
                  <option value="tcp">tcp</option>
                  <option value="udp">udp</option>
                  <option value="both">both</option>
                </select>
              </div>
              <div>
                <label htmlFor="pm">{t("fwPorts")}</label>
                <textarea id="pm" rows={3} value={portMembers} onChange={(e) => setPortMembers(e.target.value)} />
                <p className="field-hint">{t("fwPortsHint")}</p>
              </div>
              <button type="submit">{t("save")}</button>
            </form>
          </section>
          <section className="panel stack">
            <table className="table">
              <thead>
                <tr>
                  <th>{t("name")}</th>
                  <th>{t("fwProtocol")}</th>
                  <th>{t("fwPorts")}</th>
                  <th>{t("actions")}</th>
                </tr>
              </thead>
              <tbody>
                {portGroups.map((g) => (
                  <tr key={g.id}>
                    <td>{g.name}</td>
                    <td>{g.protocol}</td>
                    <td>
                      <code>{(g.ports || []).join(", ")}</code>
                    </td>
                    <td>
                      <button type="button" className="ghost" onClick={() => void deletePort(g.id)}>
                        {t("delete")}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>
      )}
    </div>
  );
}
