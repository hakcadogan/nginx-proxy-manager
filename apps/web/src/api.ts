import i18n from "./i18n";
import { beginOp, endOp, flashToast, isMutatingMethod } from "./toast";

export type User = { id: string; email: string; role: string; mfa_enabled?: boolean };

function csrfToken(): string {
  const m = document.cookie.match(/(?:^|; )nsp_csrf=([^;]*)/);
  return m ? decodeURIComponent(m[1]) : "";
}

function isLoginAttempt(path: string): boolean {
  return (
    path.includes("/auth/login") ||
    path.includes("/auth/mfa/login")
  );
}

/** Session expired / missing → send user to login (skip login attempts). */
function redirectToLoginIfNeeded(path: string, status: number) {
  if (status !== 401) return;
  if (isLoginAttempt(path)) return;
  if (window.location.pathname.startsWith("/login")) return;
  const next = `${window.location.pathname}${window.location.search}`;
  const q = next && next !== "/" ? `?next=${encodeURIComponent(next)}` : "";
  window.location.assign(`/login${q}`);
}

export async function api<T>(
  path: string,
  opts: RequestInit = {},
): Promise<T> {
  const headers = new Headers(opts.headers || {});
  if (opts.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const method = (opts.method || "GET").toUpperCase();
  const mutating = isMutatingMethod(method);
  if (mutating) {
    headers.set("X-CSRF-Token", csrfToken());
    beginOp();
  }
  try {
    const res = await fetch(path, { ...opts, headers, credentials: "include" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      redirectToLoginIfNeeded(path, res.status);
      const msg = data?.error?.message || res.statusText;
      if (mutating) flashToast("err", msg || i18n.t("opFailed"));
      throw new Error(msg);
    }
    if (mutating) flashToast("ok", i18n.t("opDone"));
    return data as T;
  } catch (err) {
    if (mutating && err instanceof TypeError) {
      flashToast("err", i18n.t("opFailed"));
    }
    throw err;
  } finally {
    if (mutating) endOp();
  }
}
