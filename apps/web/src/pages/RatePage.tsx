import { FormEvent, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import HelpTip from "../components/HelpTip";
import RowActions from "../components/RowActions";

type Profile = {
  id: string;
  name: string;
  requests_per_second: number;
  burst: number;
  connections_per_ip: number;
  retry_after_seconds: number;
};

type Rule = {
  id: string;
  name: string;
  enabled: boolean;
  host_id?: string | null;
  path_prefix: string;
  methods: string[];
  characteristic: string;
  header_name?: string;
  requests_per_period: number;
  period_seconds: number;
  duration_seconds: number;
};

type HostOpt = { id: string; primary_domain: string };

const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const PERIODS = [10, 30, 60, 120, 300, 600];

export default function RatePage() {
  const { t } = useTranslation();
  const [items, setItems] = useState<Profile[]>([]);
  const [rules, setRules] = useState<Rule[]>([]);
  const [hosts, setHosts] = useState<HostOpt[]>([]);
  const [ipActive, setIpActive] = useState(false);
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");
  const emptyForm = () => ({
    name: "",
    requests_per_second: 10,
    burst: 20,
    connections_per_ip: 20,
    retry_after_seconds: 1,
  });
  const emptyRule = () => ({
    name: "",
    enabled: true,
    host_id: "",
    path_prefix: "/",
    methods: [] as string[],
    characteristic: "ip",
    header_name: "",
    requests_per_period: 100,
    period_seconds: 60,
    duration_seconds: 60,
  });
  const [form, setForm] = useState(emptyForm);
  const [ruleForm, setRuleForm] = useState(emptyRule);
  const [editing, setEditing] = useState<string | null>(null);
  const [editingRule, setEditingRule] = useState<string | null>(null);

  async function load() {
    const [data, ruleData, hostData] = await Promise.all([
      api<{ items: Profile[]; ip_rate_active?: boolean }>("/api/v1/rate-limits"),
      api<{ items: Rule[]; ip_rate_active?: boolean }>("/api/v1/rate-rules"),
      api<{ items: HostOpt[] }>("/api/v1/hosts"),
    ]);
    setItems(data.items || []);
    setRules(ruleData.items || []);
    setHosts(hostData.items || []);
    setIpActive(!!data.ip_rate_active || !!ruleData.ip_rate_active);
  }

  useEffect(() => {
    load().catch((e) => setError(String(e.message || e)));
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setOk("");
    try {
      if (editing) {
        await api(`/api/v1/rate-limits/${editing}`, {
          method: "PATCH",
          body: JSON.stringify(form),
        });
      } else {
        await api("/api/v1/rate-limits", { method: "POST", body: JSON.stringify(form) });
      }
      setForm(emptyForm());
      setEditing(null);
      setOk(t("savedOk"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  async function saveRule(e: FormEvent) {
    e.preventDefault();
    setError("");
    setOk("");
    const body = {
      ...ruleForm,
      host_id: ruleForm.host_id || null,
      header_name: ruleForm.characteristic === "header" ? ruleForm.header_name : "",
    };
    try {
      if (editingRule) {
        await api(`/api/v1/rate-rules/${editingRule}`, {
          method: "PATCH",
          body: JSON.stringify(body),
        });
      } else {
        await api("/api/v1/rate-rules", { method: "POST", body: JSON.stringify(body) });
      }
      setRuleForm(emptyRule());
      setEditingRule(null);
      setOk(t("rateRuleSaved"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  async function remove(p: Profile) {
    if (!window.confirm(t("confirmDeleteNamed", { name: p.name }))) return;
    setError("");
    setOk("");
    try {
      await api(`/api/v1/rate-limits/${p.id}`, { method: "DELETE" });
      if (editing === p.id) {
        setEditing(null);
        setForm(emptyForm());
      }
      setOk(t("savedOk"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  async function removeRule(rule: Rule) {
    if (!window.confirm(t("confirmDeleteNamed", { name: rule.name }))) return;
    setError("");
    setOk("");
    try {
      await api(`/api/v1/rate-rules/${rule.id}`, { method: "DELETE" });
      if (editingRule === rule.id) {
        setEditingRule(null);
        setRuleForm(emptyRule());
      }
      setOk(t("savedOk"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  function startEdit(p: Profile) {
    setEditing(p.id);
    setForm({
      name: p.name,
      requests_per_second: p.requests_per_second,
      burst: p.burst,
      connections_per_ip: p.connections_per_ip,
      retry_after_seconds: p.retry_after_seconds || 1,
    });
  }

  function startEditRule(rule: Rule) {
    setEditingRule(rule.id);
    setRuleForm({
      name: rule.name,
      enabled: rule.enabled,
      host_id: rule.host_id || "",
      path_prefix: rule.path_prefix || "/",
      methods: rule.methods || [],
      characteristic: rule.characteristic || "ip",
      header_name: rule.header_name || "",
      requests_per_period: rule.requests_per_period,
      period_seconds: rule.period_seconds,
      duration_seconds: rule.duration_seconds,
    });
  }

  function hostLabel(id?: string | null) {
    if (!id) return t("rateRuleAllHosts");
    return hosts.find((h) => h.id === id)?.primary_domain || id;
  }

  function toggleMethod(method: string) {
    setRuleForm((prev) => ({
      ...prev,
      methods: prev.methods.includes(method)
        ? prev.methods.filter((m) => m !== method)
        : [...prev.methods, method],
    }));
  }

  return (
    <div className="stack">
      {!ipActive && <div className="callout warn">{t("rateNeedsTrustedProxies")}</div>}
      {error && <p className="error">{error}</p>}
      {ok && <p className="ok">{ok}</p>}

      <div className="grid two">
        <section className="panel">
          <h2 className="heading-with-help">
            {t("rateRules")}
            <HelpTip text={t("helpRateRules")} />
          </h2>
          <table className="table">
            <thead>
              <tr>
                <th>{t("name")}</th>
                <th>{t("rateRuleMatch")}</th>
                <th>{t("rateRuleCount")}</th>
                <th>{t("rateRuleLimit")}</th>
                <th>{t("enabled")}</th>
                <th>{t("actions")}</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((rule) => (
                <tr key={rule.id}>
                  <td>{rule.name}</td>
                  <td>
                    {hostLabel(rule.host_id)} · {rule.path_prefix}
                    {rule.methods?.length ? ` · ${rule.methods.join(",")}` : ""}
                  </td>
                  <td>
                    {rule.characteristic === "header" ? rule.header_name : t("rateRuleByIP")}
                  </td>
                  <td>
                    {rule.requests_per_period}/{rule.period_seconds}s · {rule.duration_seconds}s
                  </td>
                  <td>{rule.enabled ? t("enabled") : t("disabled")}</td>
                  <td>
                    <RowActions
                      editLabel={t("edit")}
                      deleteLabel={t("delete")}
                      onEdit={() => startEditRule(rule)}
                      onDelete={() => void removeRule(rule)}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted" style={{ marginTop: "1rem" }}>
            {t("rateRuleHint")}
          </p>
        </section>
        <section className="panel">
          <h2>{editingRule ? t("edit") : t("createRateRule")}</h2>
          <form className="stack" onSubmit={(e) => void saveRule(e)}>
            <div>
              <label>{t("name")}</label>
              <input
                required
                value={ruleForm.name}
                onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })}
              />
            </div>
            <label className="row" style={{ gap: 8 }}>
              <input
                type="checkbox"
                checked={ruleForm.enabled}
                onChange={(e) => setRuleForm({ ...ruleForm, enabled: e.target.checked })}
              />
              {t("enabled")}
            </label>
            <div>
              <label>{t("rateRuleHost")}</label>
              <select
                value={ruleForm.host_id}
                onChange={(e) => setRuleForm({ ...ruleForm, host_id: e.target.value })}
              >
                <option value="">{t("rateRuleAllHosts")}</option>
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.primary_domain}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label>{t("rateRulePath")}</label>
              <input
                value={ruleForm.path_prefix}
                onChange={(e) => setRuleForm({ ...ruleForm, path_prefix: e.target.value })}
                placeholder="/login"
              />
            </div>
            <div>
              <label>{t("rateRuleMethods")}</label>
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                {METHODS.map((m) => (
                  <label key={m} className="row" style={{ gap: 4 }}>
                    <input
                      type="checkbox"
                      checked={ruleForm.methods.includes(m)}
                      onChange={() => toggleMethod(m)}
                    />
                    {m}
                  </label>
                ))}
              </div>
            </div>
            <div>
              <label>{t("rateRuleCharacteristic")}</label>
              <select
                value={ruleForm.characteristic}
                onChange={(e) => setRuleForm({ ...ruleForm, characteristic: e.target.value })}
              >
                <option value="ip">{t("rateRuleByIP")}</option>
                <option value="header">{t("rateRuleByHeader")}</option>
              </select>
            </div>
            {ruleForm.characteristic === "header" && (
              <div>
                <label>{t("rateRuleHeader")}</label>
                <input
                  required
                  value={ruleForm.header_name}
                  onChange={(e) => setRuleForm({ ...ruleForm, header_name: e.target.value })}
                  placeholder="X-Api-Key"
                />
              </div>
            )}
            <div>
              <label>{t("rateRuleRequests")}</label>
              <input
                type="number"
                min={1}
                value={ruleForm.requests_per_period}
                onChange={(e) => setRuleForm({ ...ruleForm, requests_per_period: Number(e.target.value) })}
              />
            </div>
            <div>
              <label>{t("rateRulePeriod")}</label>
              <select
                value={ruleForm.period_seconds}
                onChange={(e) => setRuleForm({ ...ruleForm, period_seconds: Number(e.target.value) })}
              >
                {PERIODS.map((p) => (
                  <option key={p} value={p}>
                    {p}s
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="heading-with-help">
                {t("rateRuleDuration")}
                <HelpTip text={t("helpRateRuleDuration")} />
              </label>
              <input
                type="number"
                min={1}
                max={86400}
                value={ruleForm.duration_seconds}
                onChange={(e) => setRuleForm({ ...ruleForm, duration_seconds: Number(e.target.value) })}
              />
            </div>
            <div className="row">
              <button type="submit">{t("save")}</button>
              {editingRule && (
                <button
                  type="button"
                  className="secondary"
                  onClick={() => {
                    setEditingRule(null);
                    setRuleForm(emptyRule());
                  }}
                >
                  {t("cancelEdit")}
                </button>
              )}
            </div>
          </form>
        </section>
      </div>

      <div className="grid two">
        <section className="panel">
          <h2 className="heading-with-help">
            {t("rateLimits")}
            <HelpTip text={t("helpRate")} />
          </h2>
          <table className="table">
            <thead>
              <tr>
                <th>{t("name")}</th>
                <th>
                  <span className="heading-with-help">
                    RPS
                    <HelpTip text={t("helpRps")} />
                  </span>
                </th>
                <th>
                  <span className="heading-with-help">
                    Burst
                    <HelpTip text={t("helpBurst")} />
                  </span>
                </th>
                <th>
                  <span className="heading-with-help">
                    {t("connPerIp")}
                    <HelpTip text={t("helpConnPerIp")} />
                  </span>
                </th>
                <th>
                  <span className="heading-with-help">
                    {t("retryAfter")}
                    <HelpTip text={t("helpRetryAfter")} />
                  </span>
                </th>
                <th>{t("actions")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((p) => (
                <tr key={p.id}>
                  <td>{p.name}</td>
                  <td>{p.requests_per_second}</td>
                  <td>{p.burst}</td>
                  <td>{p.connections_per_ip}</td>
                  <td>{p.retry_after_seconds ?? 1}s</td>
                  <td>
                    <RowActions
                      editLabel={t("edit")}
                      deleteLabel={t("delete")}
                      onEdit={() => startEdit(p)}
                      onDelete={() => void remove(p)}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted" style={{ marginTop: "1rem" }}>
            {t("ratePageHint")}
          </p>
        </section>
        <section className="panel">
          <h2>{editing ? t("edit") : t("createRateProfile")}</h2>
          <form className="stack" onSubmit={(e) => void onSubmit(e)}>
            <div>
              <label>{t("name")}</label>
              <input
                required
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
              />
            </div>
            <div>
              <label className="heading-with-help">
                RPS
                <HelpTip text={t("helpRps")} />
              </label>
              <input
                type="number"
                min={0.1}
                step={0.1}
                value={form.requests_per_second}
                onChange={(e) => setForm({ ...form, requests_per_second: Number(e.target.value) })}
              />
            </div>
            <div>
              <label className="heading-with-help">
                Burst
                <HelpTip text={t("helpBurst")} />
              </label>
              <input
                type="number"
                min={0}
                value={form.burst}
                onChange={(e) => setForm({ ...form, burst: Number(e.target.value) })}
              />
            </div>
            <div>
              <label className="heading-with-help">
                {t("connPerIp")}
                <HelpTip text={t("helpConnPerIp")} />
              </label>
              <input
                type="number"
                min={1}
                value={form.connections_per_ip}
                onChange={(e) => setForm({ ...form, connections_per_ip: Number(e.target.value) })}
              />
            </div>
            <div>
              <label className="heading-with-help">
                {t("retryAfter")}
                <HelpTip text={t("helpRetryAfter")} />
              </label>
              <input
                type="number"
                min={1}
                max={3600}
                value={form.retry_after_seconds}
                onChange={(e) => setForm({ ...form, retry_after_seconds: Number(e.target.value) })}
              />
            </div>
            <div className="row">
              <button type="submit">{t("save")}</button>
              {editing && (
                <button
                  type="button"
                  className="secondary"
                  onClick={() => {
                    setEditing(null);
                    setForm(emptyForm());
                  }}
                >
                  {t("cancelEdit")}
                </button>
              )}
            </div>
          </form>
        </section>
      </div>
    </div>
  );
}
