import { FormEvent, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { api, User } from "../api";
import HelpTip from "../components/HelpTip";

type Status = { enabled: boolean; configured: boolean };
type Settings = {
  enabled: boolean;
  base_url: string;
  model: string;
  context: string;
  key_configured: boolean;
};
type Draft = {
  kind: string;
  rule_id?: string;
  path_prefix?: string;
  reason?: string;
  name?: string;
  action?: string;
  direction?: string;
  source?: string;
};
type ChatReply = { answer: string; sources: string[]; draft?: Draft | null };
type Turn = { role: "user" | "assistant"; text: string; sources?: string[]; draft?: Draft | null };

export default function AssistantPage({ user }: { user: User }) {
  const { t, i18n } = useTranslation();
  const [status, setStatus] = useState<Status | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [baseURL, setBaseURL] = useState("");
  const [model, setModel] = useState("");
  const [context, setContext] = useState("counts");
  const [apiKey, setApiKey] = useState("");
  const [message, setMessage] = useState("");
  const [turns, setTurns] = useState<Turn[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const admin = user.role === "admin";

  useEffect(() => {
    api<Status>("/api/v1/assistant/status")
      .then(setStatus)
      .catch((e) => setError(e instanceof Error ? e.message : "error"));
    if (!admin) return;
    api<Settings>("/api/v1/settings/assistant")
      .then((s) => {
        setSettings(s);
        setEnabled(s.enabled);
        setBaseURL(s.base_url);
        setModel(s.model);
        setContext(s.context || "counts");
      })
      .catch((e) => setError(e instanceof Error ? e.message : "error"));
  }, [admin]);

  async function saveSettings(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const saved = await api<Settings>("/api/v1/settings/assistant", {
        method: "PUT",
        body: JSON.stringify({
          enabled,
          base_url: baseURL,
          model,
          context,
          api_key: apiKey,
        }),
      });
      setSettings(saved);
      setApiKey("");
      setStatus({ enabled: saved.enabled, configured: saved.enabled && saved.key_configured && !!saved.base_url && !!saved.model });
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    } finally {
      setBusy(false);
    }
  }

  async function send(e: FormEvent) {
    e.preventDefault();
    const text = message.trim();
    if (!text || !status?.configured) return;
    setError("");
    setBusy(true);
    setTurns((prev) => [...prev, { role: "user", text }]);
    setMessage("");
    try {
      const reply = await api<ChatReply>("/api/v1/assistant/chat", {
        method: "POST",
        body: JSON.stringify({ message: text, lang: i18n.language === "en" ? "en" : "tr" }),
      });
      setTurns((prev) => [...prev, { role: "assistant", text: reply.answer, sources: reply.sources, draft: reply.draft }]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "error");
    } finally {
      setBusy(false);
    }
  }

  function draftHref(draft: Draft) {
    if (draft.kind === "firewall_rule") {
      const q = new URLSearchParams({
        draft: "1",
        name: draft.name || "",
        action: draft.action || "",
        direction: draft.direction || "",
        source: draft.source || "",
      });
      return `/firewall?${q.toString()}`;
    }
    const q = new URLSearchParams({
      tab: "exceptions",
      rule_id: draft.rule_id || "",
      path_prefix: draft.path_prefix || "",
      reason: draft.reason || "",
    });
    return `/waf?${q.toString()}`;
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="heading-with-help">
            {t("assistant")}
            <HelpTip text={t("helpAssistant")} />
          </h1>
          <p className="muted">{t("assistantLead")}</p>
        </div>
      </div>
      {error && <div className="error">{error}</div>}
      {admin && (
        <form className="panel assistant-settings" onSubmit={(e) => void saveSettings(e)}>
          <h2>{t("assistantSettings")}</h2>
          <label className="assistant-check">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            {t("assistantEnabled")}
          </label>
          <label>
            {t("assistantBaseURL")}
            <input value={baseURL} onChange={(e) => setBaseURL(e.target.value)} placeholder="https://api.openai.com/v1" />
          </label>
          <label>
            {t("assistantModel")}
            <input value={model} onChange={(e) => setModel(e.target.value)} />
          </label>
          <label>
            {t("assistantContext")}
            <select value={context} onChange={(e) => setContext(e.target.value)}>
              <option value="counts">{t("assistantContextCounts")}</option>
              <option value="masked">{t("assistantContextMasked")}</option>
            </select>
          </label>
          <label>
            {t("assistantAPIKey")}
            <input
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder={settings?.key_configured ? t("assistantKeySet") : t("assistantKeyMissing")}
              autoComplete="off"
            />
          </label>
          <button type="submit" disabled={busy}>
            {t("save")}
          </button>
        </form>
      )}
      {status && !status.configured && <p className="muted">{t("assistantDisabled")}</p>}
      <section className="panel assistant-chat">
        <div className="assistant-turns">
          {turns.map((turn, i) => (
            <article key={i} className={turn.role === "user" ? "assistant-turn user" : "assistant-turn"}>
              <p>{turn.text}</p>
              {turn.sources && turn.sources.length > 0 && (
                <p className="muted">
                  {t("assistantSources")}: {turn.sources.join(", ")}
                </p>
              )}
              {turn.draft && (
                <p>
                  <Link to={draftHref(turn.draft)}>{t("assistantOpenDraft")}</Link>
                </p>
              )}
            </article>
          ))}
        </div>
        <form className="assistant-compose" onSubmit={(e) => void send(e)}>
          <textarea
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            maxLength={2000}
            rows={3}
            disabled={!status?.configured || busy}
            placeholder={t("assistantPlaceholder")}
          />
          <button type="submit" disabled={!status?.configured || busy || !message.trim()}>
            {t("assistantSend")}
          </button>
        </form>
      </section>
    </>
  );
}
