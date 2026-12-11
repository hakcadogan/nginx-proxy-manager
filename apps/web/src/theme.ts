export type ThemeMode = "light" | "dark";

const KEY = "nsp_theme";

export function getStoredTheme(): ThemeMode {
  const v = localStorage.getItem(KEY);
  return v === "dark" ? "dark" : "light";
}

export function applyTheme(mode: ThemeMode) {
  document.documentElement.dataset.theme = mode;
  document.documentElement.style.colorScheme = mode;
}

export function setTheme(mode: ThemeMode) {
  localStorage.setItem(KEY, mode);
  applyTheme(mode);
}

/** Call before React paint to avoid light→dark flash. */
export function initTheme() {
  applyTheme(getStoredTheme());
}
