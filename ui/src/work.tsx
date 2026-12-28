import { CircleAlert, CircleCheck, Info, LoaderCircle } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import type { Fault, Said, Work } from "./api";
import { Dialog, Problem } from "./components";
import { t } from "./i18n";

/** A sentence of the core, in the language of the screen. */
export const say = (s: Said) => t(s.text, ...s.args);
export const problem = (f: Fault) => ({ code: f.code, detail: [f.what && say(f.what), f.detail].filter(Boolean).join("\n") });

/** `children` go after the result, for what the user has to do next. */
export function WorkDialog({ title, w, close, children }: { title: string; w: Work<unknown>; close: () => void; children?: ReactNode }) {
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => { void end.current?.scrollIntoView({ block: "nearest" }); }, [w.steps.length, w.running]);
  const icons = { running: [LoaderCircle, "var(--blue)", "Working"], done: [CircleCheck, "var(--green)", "Done"], notice: [Info, "var(--folder)", "To know"], failed: [CircleAlert, "var(--red)", "Failed"] } as const;
  return (
    <Dialog wide title={title} close={close} lead={w.running && <span className="note">{t("You can close this: it goes on by itself")}</span>}>
      <ol className="worksteps">{w.steps.map((s, i) => {
        const [Icon, color, label] = icons[s.state];
        return <li key={i}><Icon size={16} color={color} className={s.state === "running" ? "spin" : ""} aria-label={t(label)} /><span>{say(s.what)}</span></li>;
      })}</ol>
      {w.result && <p className="st ok"><i />{say(w.result)}</p>}
      {w.fault && <Problem error={problem(w.fault)} />}
      {children}
      {w.log && <details><summary>{t("What the server wrote")}</summary><pre className="code box">{w.log}</pre></details>}
      <div ref={end} />
    </Dialog>
  );
}

/** Follows the operation of a server, also one that started elsewhere. `read` asks for it. */
export function useWork<A>(id: string, read: (id: string) => Promise<Work<A> | null>, ended: () => unknown) {
  const [work, setWork] = useState<Work<A> | null>(null);
  const [kick, setKick] = useState(0);
  const after = useRef(ended);
  after.current = ended;
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    let busy = kick > 0;
    const look = async () => {
      const w = await read(id).catch(() => null);
      if (!alive) return;
      setWork(w);
      if (busy && !w?.running) void after.current();
      busy = !!w?.running;
      timer = setTimeout(look, busy ? 1000 : 5000);
    };
    void look();
    return () => { alive = false; clearTimeout(timer); };
  }, [id, kick]);
  return { work, follow: (w: Work<A>) => { setWork(w); setKick((k) => k + 1); } };
}
