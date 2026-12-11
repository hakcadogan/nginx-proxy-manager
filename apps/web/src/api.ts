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
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    headers.set("X-CSRF-Token", csrfToken());
  }
  const res = await fetch(path, { ...opts, headers, credentials: "include" });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    redirectToLoginIfNeeded(path, res.status);
    const msg = data?.error?.message || res.statusText;
    throw new Error(msg);
  }
  return data as T;
}
