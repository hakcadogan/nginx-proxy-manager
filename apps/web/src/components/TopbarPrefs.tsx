import { useTranslation } from "react-i18next";
import { ThemeMode } from "../theme";

type Props = {
  theme: ThemeMode;
  onThemeChange: (mode: ThemeMode) => void;
  onLangChange: (lng: string) => void;
};

export default function TopbarPrefs({ theme, onThemeChange, onLangChange }: Props) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language.startsWith("tr") ? "tr" : "en";

  return (
    <>
      <button
        type="button"
        className="icon-btn secondary"
        title={t("language")}
        aria-label={t("language")}
        onClick={() => onLangChange(lang === "tr" ? "en" : "tr")}
      >
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="9" />
          <path d="M3 12h18" />
          <path d="M12 3a14 14 0 0 1 0 18" />
          <path d="M12 3a14 14 0 0 0 0 18" />
        </svg>
      </button>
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
    </>
  );
}
