import { AlertTriangle, CircleCheck, FolderOpen, LoaderCircle, X, type LucideIcon } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { Progress, Status } from "./api";
import { bytes, errorText, every, relative, t } from "./i18n";
import { dismiss, fail, useApp, useUi } from "./state";

export function Btn(p: {
  icon?: LucideIcon; label: string; onClick?: () => unknown; kind?: "solid" | "line" | "danger"; iconOnly?: boolean;
  disabled?: boolean; submit?: boolean; className?: string;
}) {
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  // An async action disables its own button until it finishes, and its error is always shown.
  const click = async () => {
    const r = p.onClick?.();
    if (!(r instanceof Promise)) return;
    setBusy(true);
    try { await r; } catch (e) { fail(e); } finally { if (alive.current) setBusy(false); }
  };
  const Icon = busy ? LoaderCircle : p.icon;
  return (
    <button type={p.submit ? "submit" : "button"} disabled={p.disabled || busy} title={p.iconOnly ? p.label : undefined}
      aria-label={p.iconOnly ? p.label : undefined} onClick={p.submit ? undefined : (e) => { e.stopPropagation(); void click(); }}
      className={`btn ${p.kind ?? ""} ${p.iconOnly ? "icon" : ""} ${p.className ?? ""}`}>
      {Icon && <Icon size={16} className={busy ? "spin" : ""} />}
      {!p.iconOnly && <span>{p.label}</span>}
    </button>
  );
}

export function Switch({ on, set, label }: { on: boolean; set: (v: boolean) => void; label: string }) {
  return <button type="button" role="switch" aria-checked={on} aria-label={label} className="switch" onClick={(e) => { e.stopPropagation(); set(!on); }} />;
}

export function Seg<T extends string>({ value, set, options }: { value: T; set: (v: T) => void; options: [T, string][] }) {
  return (
    <div className="seg">
      {options.map(([v, label]) => (
        <button type="button" key={v} className={v === value ? "on" : ""} aria-pressed={v === value} onClick={() => set(v)}>{label}</button>
      ))}
    </div>
  );
}

export function Field({ label, hint, children, className }: { label: string; hint?: string; children: ReactNode; className?: string }) {
  return <label className={`field ${className ?? ""}`}><span>{label}</span>{children}{hint && <small>{hint}</small>}</label>;
}

export function Toggle({ label, hint, on, set }: { label: string; hint?: string; on: boolean; set: (v: boolean) => void }) {
  return <div className="toggle"><div>{label}{hint && <p className="note">{hint}</p>}</div><Switch on={on} set={set} label={label} /></div>;
}

export function Empty({ icon: Icon = FolderOpen, color = "var(--folder)", title, text, children }: {
  icon?: LucideIcon; color?: string; title: string; text?: string; children?: ReactNode;
}) {
  return (
    <div className="empty">
      <Icon size={38} strokeWidth={1.6} color={color} />
      <h2>{title}</h2>
      {text && <p>{text}</p>}
      {children && <div className="actions">{children}</div>}
    </div>
  );
}

export const Loading = () => <div className="empty"><LoaderCircle size={26} className="spin" /></div>;

export function Problem({ error, retry }: { error: unknown; retry?: () => unknown }) {
  const { title, detail } = errorText(error);
  return <Banner title={title} text={detail}>{retry && <Btn kind="line" label={t("Refresh")} onClick={retry} />}</Banner>;
}

export function Banner({ title, text, warn, children }: { title: string; text?: string; warn?: boolean; children?: ReactNode }) {
  return (
    <div className={`banner ${warn ? "warn" : ""}`} role="status">
      <AlertTriangle size={17} />
      <div>{title}{text && <p>{text}</p>}</div>
      {children}
    </div>
  );
}

/** Modal window. `submit` keeps it open and shows the error when it fails. */
export function Dialog(p: {
  title: string; close: () => void; submit?: () => Promise<unknown>; action?: string; danger?: boolean; wide?: boolean;
  disabled?: boolean; lead?: ReactNode; children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    ref.current?.showModal();
    // Without this the first button would take the focus, even before the first field.
    const find = (s: string) => ref.current?.querySelector<HTMLElement>(`.content ${s}`);
    (find("[data-first]") ?? find(":is(input, textarea):not(:disabled)"))?.focus();
  }, []);
  return (
    <dialog ref={ref} className={p.wide ? "wide" : ""} aria-label={p.title}
      onCancel={(e) => { e.preventDefault(); if (!busy) p.close(); }}>
      <form onSubmit={async (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!p.submit || busy) return;
        setBusy(true);
        setError(null);
        try { await p.submit(); } catch (x) { setError(x); } finally { setBusy(false); }
      }}>
        <header>{p.title}</header>
        <div className="content">
          {p.children}
          {error !== null && <Problem error={error} />}
        </div>
        <footer>
          {p.lead && <div className="lead">{p.lead}</div>}
          <Btn kind="line" label={p.submit ? t("Cancel") : t("Close")} onClick={p.close} disabled={busy} />
          {p.submit && (
            <button type="submit" className={`btn ${p.danger ? "danger" : "solid"}`} disabled={busy || p.disabled}>
              {busy && <LoaderCircle size={16} className="spin" />}{p.action ?? t("Save")}
            </button>
          )}
        </footer>
      </form>
    </dialog>
  );
}

/** `calm` when nothing is lost by accepting. */
export interface Ask { title: string; text: string; action: string; calm?: boolean; run: () => Promise<unknown> }
export function Confirm({ ask, close }: { ask: Ask; close: () => void }) {
  return (
    <Dialog title={ask.title} close={close} action={ask.action} danger={!ask.calm} submit={async () => { await ask.run(); close(); }}>
      <p style={{ color: "var(--soft)", whiteSpace: "pre-line", overflowWrap: "anywhere" }}>{ask.text}</p>
    </Dialog>
  );
}

const phases: Record<string, string> = {
  listing: "Listing", comparing: "Comparing", downloading: "Copying", schema: "Reading structure", restoring: "Restoring",
};

export function ProgressLine({ p }: { p?: Progress }) {
  const known = p && p.total > 0 && p.phase !== "schema";
  return (
    <div>
      <span className="st run"><i />{t(phases[p?.phase ?? ""] ?? "Copying")}{p && p.bytes > 0 && ` ${bytes(p.bytes)}`}</span>
      <div className={`track ${known ? "" : "wait"}`}><i style={known ? { width: `${Math.max(2, (p.done / p.total) * 100)}%` } : undefined} /></div>
    </div>
  );
}

export function StatusText({ k, enabled }: { k: string; enabled: boolean }) {
  const { progress } = useUi();
  const s: Status | undefined = useApp().statuses[k];
  if (s?.phase === "running") return <ProgressLine p={progress[k]} />;
  const [cls, text] = !enabled ? ["", t("Off")]
    : !s || s.phase === "new" ? ["", t("Never copied")]
    : s.phase === "queued" ? ["run", t("Waiting to start")]
    : s.phase === "failed" ? ["bad", t("Failed")]
    : s.phase === "waiting_network" ? ["warn", t("Waiting for network")]
    : s.warnings.length ? ["warn", t("With warnings")] : ["ok", t("Safe")];
  return <span className={`st ${cls}`} title={s?.error ?? s?.warnings.join("\n")}><i />{text}</span>;
}

export function LastCopy({ s }: { s?: Status }) {
  if (!s?.last_ok) return null;
  const quiet = s.last_change && s.last_change !== s.last_ok;
  return <span title={quiet ? t("No changes since {0}", new Date(s.last_change!).toLocaleString()) : undefined}>{relative(s.last_ok)}</span>;
}

const choices = [5, 15, 30, 60, 180, 360, 720, 1440, 10080];
export function Frequency({ value, set, inherit }: { value: number | null; set: (v: number | null) => void; inherit?: number }) {
  const list = value && !choices.includes(value) ? [...choices, value].sort((a, b) => a - b) : choices;
  return (
    <select value={value ?? ""} onChange={(e) => set(e.target.value ? Number(e.target.value) : null)}>
      {inherit !== undefined && <option value="">{t("Same as Settings ({0})", every(inherit))}</option>}
      {list.map((m) => <option key={m} value={m}>{every(m)}</option>)}
    </select>
  );
}

export function Toasts() {
  const { toasts } = useUi();
  return (
    <div className="toasts" role="status" aria-live="polite">
      {toasts.map((x) => (
        <div className="toast" key={x.id}>
          {x.tone === "ok" ? <CircleCheck size={18} color="var(--green)" /> : <AlertTriangle size={18} color="var(--red)" />}
          <div>{x.title}{x.detail && <p>{x.detail}</p>}</div>
          <button aria-label={t("Close")} onClick={() => dismiss(x.id)}><X size={15} /></button>
        </div>
      ))}
    </div>
  );
}

export const matches = (q: string, ...fields: (string | null | undefined)[]) => {
  const n = q.trim().toLowerCase();
  return !n || fields.some((f) => f?.toLowerCase().includes(n));
};
