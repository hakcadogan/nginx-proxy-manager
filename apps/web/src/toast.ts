export type ToastKind = "pending" | "ok" | "err";

export type ToastItem = {
  id: number;
  kind: ToastKind;
  text: string;
};

type Listener = (state: { pending: number; items: ToastItem[] }) => void;
type Flash = { kind: Exclude<ToastKind, "pending">; text: string; ttlMs: number };

let pending = 0;
let seq = 0;
let items: ToastItem[] = [];
let queued: Flash | null = null;
const listeners = new Set<Listener>();
const timers = new Map<number, number>();

function emit() {
  const snapshot = { pending, items: items.slice() };
  listeners.forEach((fn) => fn(snapshot));
}

function clearItems() {
  timers.forEach((t) => window.clearTimeout(t));
  timers.clear();
  items = [];
}

function showFlash(kind: Exclude<ToastKind, "pending">, text: string, ttlMs: number) {
  const id = ++seq;
  items = [{ id, kind, text }];
  timers.set(
    id,
    window.setTimeout(() => dismissToast(id), ttlMs),
  );
}

export function subscribeToasts(fn: Listener): () => void {
  listeners.add(fn);
  fn({ pending, items: items.slice() });
  return () => listeners.delete(fn);
}

export function beginOp() {
  pending += 1;
  queued = null;
  clearItems();
  emit();
}

export function endOp() {
  pending = Math.max(0, pending - 1);
  if (pending === 0 && queued) {
    const next = queued;
    queued = null;
    showFlash(next.kind, next.text, next.ttlMs);
  }
  emit();
}

export function dismissToast(id: number) {
  const t = timers.get(id);
  if (t) window.clearTimeout(t);
  timers.delete(id);
  items = items.filter((x) => x.id !== id);
  emit();
}

export function flashToast(kind: Exclude<ToastKind, "pending">, text: string, ttlMs = 3800) {
  if (pending > 0) {
    queued = { kind, text, ttlMs };
    emit();
    return;
  }
  clearItems();
  showFlash(kind, text, ttlMs);
  emit();
}

export function isMutatingMethod(method: string): boolean {
  return ["POST", "PUT", "PATCH", "DELETE"].includes(method.toUpperCase());
}
