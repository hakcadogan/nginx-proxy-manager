import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { dismissToast, subscribeToasts, ToastItem } from "../toast";

export default function ToastHost() {
  const { t } = useTranslation();
  const [pending, setPending] = useState(0);
  const [items, setItems] = useState<ToastItem[]>([]);

  useEffect(() => subscribeToasts((s) => {
    setPending(s.pending);
    setItems(s.items);
  }), []);

  if (pending === 0 && items.length === 0) return null;

  return (
    <div className="toast-stack" aria-live="polite">
      {pending > 0 && (
        <div className="toast toast-pending" role="status">
          <span className="toast-spin" aria-hidden="true" />
          <span>{t("opPending")}</span>
        </div>
      )}
      {pending === 0 && items.map((item) => (
        <button
          key={item.id}
          type="button"
          className={`toast toast-${item.kind}`}
          role={item.kind === "err" ? "alert" : "status"}
          onClick={() => dismissToast(item.id)}
        >
          {item.text}
        </button>
      ))}
    </div>
  );
}
