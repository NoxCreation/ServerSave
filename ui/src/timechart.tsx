import { useState } from "react";
import { locale, t } from "./i18n";
import { ceiling, ticks, type Span, type Window } from "./monitor";

/** Fixed order, checked for people who confuse colours over the background of the app. */
export const COLORS = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"];

export interface Line { key: string; label: string }

const W = 400, H = 96;
const short = new Map<boolean, Intl.DateTimeFormat>();
const clock = (at: number, seconds: boolean) => {
  let f = short.get(seconds);
  if (!f) short.set(seconds, (f = new Intl.DateTimeFormat(locale, { hour: "2-digit", minute: "2-digit", second: seconds ? "2-digit" : undefined, hourCycle: "h23" })));
  return f.format(at);
};

/** Several measures over the same time and the same scale. It is drawn again only when its data changes. */
export function TimeChart({ title, lines, data, span, max, base, format, why }: {
  title: string; lines: Line[]; data: Window; span: Span; max?: number; /** 1024 for bytes. */ base?: number; format: (n: number) => string; why?: string;
}) {
  const [over, setOver] = useState<number | null>(null);
  const { from, to, at, cut } = data;
  const values = lines.map((l) => data.pick(l.key));
  const all = values.flatMap((v) => v.filter((x) => x !== null));
  const top = max ?? ceiling(Math.max(0, ...all), base);
  const x = (time: number) => ((time - from) / (to - from)) * W;
  const y = (v: number) => H - (Math.min(Math.max(v, 0), top) / top) * (H - 3) - 1;
  const paths = values.map((v) => {
    let d = "", pen = false;
    const alone: [number, number][] = [];
    v.forEach((n, i) => {
      if (n === null) { pen = false; return; }
      if (cut[i]) pen = false;
      const spot = `${x(at[i]).toFixed(1)} ${y(n).toFixed(1)}`;
      if (!pen && (i + 1 >= v.length || v[i + 1] === null || cut[i + 1])) alone.push([x(at[i]), y(n)]);
      d += `${pen ? "L" : "M"}${spot}`;
      pen = true;
    });
    // A point without neighbours would not be seen.
    for (const [px, py] of alone) d += `M${px.toFixed(1)} ${py.toFixed(1)}h0.01`;
    return d;
  });
  const last = values.reduce((n, v) => Math.max(n, v.findLastIndex((p) => p !== null)), -1);
  const shown = over === null ? last : at.reduce((best, a, i) => (Math.abs(a - over) < Math.abs(at[best] - over) ? i : best), 0);
  const say = (i: number) => { const n = values[i][shown]; return n == null ? "–" : format(n); };
  const move = (by: number) => { const i = Math.min(at.length - 1, Math.max(0, shown + by)); if (at.length) setOver(at[i]); };
  const single = lines.length === 1;
  return (
    <figure className="timechart">
      <figcaption><span>{title}</span>{single && last >= 0 && <b>{say(0)}</b>}<small>{over !== null && at.length > 0 ? clock(at[shown], true) : ""}</small></figcaption>
      {!single && <ul>{lines.map((l, i) => <li key={l.key}><i style={{ background: COLORS[i % COLORS.length] }} /><span>{l.label}</span><b>{say(i)}</b></li>)}</ul>}
      <div className="plot">
        <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" tabIndex={0}
          aria-label={`${title}: ${last < 0 ? t("No data") : lines.map((l, i) => `${l.label} ${say(i)}`).join(", ")}`}
          onPointerMove={(e) => { const b = e.currentTarget.getBoundingClientRect(); setOver(from + ((e.clientX - b.left) / b.width) * (to - from)); }}
          onPointerLeave={() => setOver(null)} onBlur={() => setOver(null)}
          onKeyDown={(e) => { if (e.key === "ArrowLeft" || e.key === "ArrowRight") { e.preventDefault(); move(e.key === "ArrowLeft" ? -1 : 1); } }}>
          {[1, 0.5].map((p) => <line key={p} x1={0} x2={W} y1={y(top * p)} y2={y(top * p)} />)}
          <line className="base" x1={0} x2={W} y1={H - 0.5} y2={H - 0.5} />
          {paths.map((d, i) => d && <path key={lines[i].key} d={d} stroke={COLORS[i % COLORS.length]} />)}
          {over !== null && at.length > 0 && <line className="cross" x1={x(at[shown])} x2={x(at[shown])} y1={0} y2={H} />}
        </svg>
        <span className="top">{format(top)}</span>
        {last < 0 && <span className="none">{why ?? t("No data")}</span>}
      </div>
      <div className="times">{ticks(from, to, span).map((n) => <span key={n} className={x(n) > W * 0.92 ? "last" : x(n) < W * 0.08 ? "first" : ""} style={{ left: `${(x(n) / W) * 100}%` }}>{clock(n, span < 900)}</span>)}</div>
    </figure>
  );
}
