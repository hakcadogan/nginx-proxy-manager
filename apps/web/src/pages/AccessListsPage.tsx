import { FormEvent, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "../api";
import HelpTip from "../components/HelpTip";

type Item = { directive: "allow" | "deny"; value: string; sort_order?: number };

type AccessList = {
  id: string;
  name: string;
  description: string;
  match_source: "client" | "peer";
  enabled: boolean;
  items: Item[];
};

type FormState = {
  name: string;
  description: string;
  match_source: "client" | "peer";
  enabled: boolean;
  items: Item[];
};

const emptyItem = (): Item => ({ directive: "allow", value: "" });

const emptyForm = (): FormState => ({
  name: "",
  description: "",
  match_source: "client",
  enabled: true,
  items: [emptyItem()],
});

export default function AccessListsPage() {
  const { t } = useTranslation();
  const [lists, setLists] = useState<AccessList[]>([]);
  const [trustedSet, setTrustedSet] = useState(false);
  const [error, setError] = useState("");
  const [ok, setOk] = useState("");
  const [form, setForm] = useState<FormState>(emptyForm);
  const [editing, setEditing] = useState<string | null>(null);

  function normalizeItems(raw: Item[]): Item[] {
    return (raw || [])
      .map((it, i) => ({
        directive: it.directive === "deny" ? ("deny" as const) : ("allow" as const),
        value: (it.value || "").trim(),
        sort_order: i,
      }))
      .filter((it) => it.value);
  }

  async function load() {
    const data = await api<{ items: AccessList[]; trusted_proxies_set?: boolean }>("/api/v1/access-lists");
    setLists(data.items || []);
    setTrustedSet(!!data.trusted_proxies_set);
  }

  useEffect(() => {
    load().catch((e) => setError(String(e.message || e)));
  }, []);

  function updateItem(index: number, patch: Partial<Item>) {
    setForm((prev) => {
      const next = prev.items.map((it, i) => (i === index ? { ...it, ...patch } : it));
      return { ...prev, items: next };
    });
  }

  function addItem() {
    // Insert before the first deny (NPM-style: allows stay above deny all).
    setForm((prev) => {
      const next = [...prev.items];
      const denyIdx = next.findIndex((it) => it.directive === "deny");
      const row = emptyItem();
      if (denyIdx === -1) {
        next.push(row);
      } else {
        next.splice(denyIdx, 0, row);
      }
      return { ...prev, items: next };
    });
  }

  function removeItem(index: number) {
    setForm((prev) => {
      const next = prev.items.filter((_, i) => i !== index);
      return { ...prev, items: next.length ? next : [emptyItem()] };
    });
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setOk("");
    const body = {
      name: form.name.trim(),
      description: form.description.trim(),
      match_source: form.match_source,
      enabled: form.enabled,
      items: normalizeItems(form.items),
    };
    try {
      if (editing) {
        await api(`/api/v1/access-lists/${editing}`, { method: "PATCH", body: JSON.stringify(body) });
      } else {
        await api("/api/v1/access-lists", { method: "POST", body: JSON.stringify(body) });
      }
      setForm(emptyForm());
      setEditing(null);
      setOk(t("savedOk"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  async function remove(a: AccessList) {
    if (!window.confirm(t("confirmDeleteNamed", { name: a.name }))) return;
    setError("");
    setOk("");
    try {
      await api(`/api/v1/access-lists/${a.id}`, { method: "DELETE" });
      if (editing === a.id) {
        setEditing(null);
        setForm(emptyForm());
      }
      setOk(t("savedOk"));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  function startEdit(a: AccessList) {
    setEditing(a.id);
    const rows = (a.items || []).map((it) => ({
      directive: (it.directive === "deny" ? "deny" : "allow") as "allow" | "deny",
      value: it.value || "",
    }));
    setForm({
      name: a.name,
      description: a.description || "",
      match_source: a.match_source || "client",
      enabled: a.enabled,
      items: rows.length ? rows : [emptyItem()],
    });
  }

  async function loadCloudflarePreset() {
    setError("");
    try {
      const preset = await api<{
        name: string;
        description: string;
        match_source: "peer";
        items: Item[];
      }>("/api/v1/access-lists/presets/cloudflare");
      const rows: Item[] = (preset.items || []).map((it) => ({
        directive: "allow" as const,
        value: it.value,
      }));
      // NPM style: end with deny all (shown in UI; peer geo ignores "all", client uses it)
      rows.push({ directive: "deny", value: "all" });
      setForm({
        name: form.name || preset.name,
        description: preset.description,
        match_source: "peer",
        enabled: true,
        items: rows.length ? rows : [emptyItem()],
      });
      setOk(t("accessListPresetLoaded"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    }
  }

  return (
    <div className="grid two">
      <section className="panel">
        <h2 className="heading-with-help">
          {t("accessLists")}
          <HelpTip text={t("helpAccessLists")} />
        </h2>
        {form.match_source === "peer" && !trustedSet && (
          <div className="callout warn">{t("accessListPeerNeedsTrusted")}</div>
        )}
        {error && <p className="error">{error}</p>}
        {ok && <p className="ok">{ok}</p>}
        <table className="table">
          <thead>
            <tr>
              <th>{t("name")}</th>
              <th>{t("accessListMatchSource")}</th>
              <th>{t("accessListItemCount")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {lists.map((a) => (
              <tr key={a.id}>
                <td>
                  {a.name}
                  {!a.enabled && <span className="muted"> ({t("disabled")})</span>}
                </td>
                <td>{a.match_source === "peer" ? t("accessListPeer") : t("accessListClient")}</td>
                <td>{(a.items || []).length}</td>
                <td className="row">
                  <button type="button" className="secondary" onClick={() => startEdit(a)}>
                    {t("edit")}
                  </button>
                  <button type="button" className="secondary" onClick={() => void remove(a)}>
                    {t("delete")}
                  </button>
                </td>
              </tr>
            ))}
            {lists.length === 0 && (
              <tr>
                <td colSpan={4} className="muted">
                  {t("accessListsEmpty")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </section>

      <section className="panel">
        <h2>{editing ? t("editAccessList") : t("createAccessList")}</h2>
        <form className="stack" onSubmit={onSubmit}>
          <label>
            {t("name")}
            <input
              required
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
            />
          </label>
          <label>
            {t("description")}
            <input
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
            />
          </label>
          <label className="heading-with-help">
            {t("accessListMatchSource")}
            <HelpTip text={t("helpAccessListMatch")} />
            <select
              value={form.match_source}
              onChange={(e) =>
                setForm({ ...form, match_source: e.target.value as "client" | "peer" })
              }
            >
              <option value="client">{t("accessListClient")}</option>
              <option value="peer">{t("accessListPeer")}</option>
            </select>
          </label>
          <label className="check-row">
            <input
              type="checkbox"
              checked={form.enabled}
              onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
            />
            {t("enabled")}
          </label>

          <div>
            <div className="heading-with-help" style={{ marginBottom: "0.5rem" }}>
              <strong>{t("accessListItems")}</strong>
              <HelpTip text={t("helpAccessListItems")} />
            </div>
            <div className="acl-rows">
              {form.items.map((it, i) => (
                <div className="acl-row" key={i}>
                  <select
                    aria-label={t("accessListDirective")}
                    value={it.directive}
                    onChange={(e) =>
                      updateItem(i, {
                        directive: e.target.value === "deny" ? "deny" : "allow",
                      })
                    }
                  >
                    <option value="allow">allow</option>
                    <option value="deny">deny</option>
                  </select>
                  <input
                    aria-label={t("accessListValue")}
                    value={it.value}
                    onChange={(e) => updateItem(i, { value: e.target.value })}
                    placeholder="203.0.113.0/24"
                    spellCheck={false}
                  />
                  <button
                    type="button"
                    className="secondary icon-btn"
                    aria-label={t("delete")}
                    onClick={() => removeItem(i)}
                    disabled={form.items.length <= 1 && !it.value}
                  >
                    ×
                  </button>
                </div>
              ))}
            </div>
            <p className="field-hint">{t("accessListOrderNote")}</p>
            <div className="row" style={{ justifyContent: "flex-end", marginTop: "0.5rem" }}>
              <button type="button" className="secondary" onClick={addItem}>
                {t("accessListAdd")}
              </button>
            </div>
          </div>

          <div className="row">
            <button type="submit">{t("save")}</button>
            <button type="button" className="secondary" onClick={() => void loadCloudflarePreset()}>
              {t("accessListCloudflarePreset")}
            </button>
            {editing && (
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  setEditing(null);
                  setForm(emptyForm());
                }}
              >
                {t("cancel")}
              </button>
            )}
          </div>
        </form>
      </section>
    </div>
  );
}
