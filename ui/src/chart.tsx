import { useState } from "react";
import { t } from "./i18n";

export interface Point { at: number; value: number | null }

const W = 320, H = 84;

/** One measure over time. The line breaks where there is no data. */
export function Chart({ title, points, max, format, when }: {
  title: string; points: Point[]; max?: number; format: (n: number) => string; when: (at: number) => string;
}) {
  const [at, setAt] = useState<number | null>(null);
  const values = points.flatMap((p) => (p.value === null ? [] : [p.value]));
  const top = max ?? (Math.max(0, ...values) * 1.1 || 1);
  const x = (i: number) => (points.length < 2 ? W : (i / (points.length - 1)) * W);
  const y = (v: number) => H - 2 - (Math.min(v, top) / top) * (H - 6);
  const lines: string[] = [];
  let pen = false;
  points.forEach((p, i) => {
    if (p.value === null) { pen = false; return; }
    const spot = `${x(i).toFixed(1)} ${y(p.value).toFixed(1)}`;
    if (pen) lines[lines.length - 1] += ` L${spot}`; else lines.push(`M${spot}`);
    pen = true;
  });
  const last = points.findLastIndex((p) => p.value !== null);
  const shown = at ?? last;
  const p = points[shown];
  const move = (by: number) => setAt(Math.min(points.length - 1, Math.max(0, shown + by)));
  return (
    <figure className="chart">
      <figcaption><span>{title}</span><b>{p?.value != null ? format(p.value) : t("No data")}</b><small>{p && at !== null ? when(p.at) : ""}</small></figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" tabIndex={0} aria-label={`${title}: ${p?.value != null ? `${format(p.value)}, ${when(p.at)}` : t("No data")}`}
        onPointerMove={(e) => { const b = e.currentTarget.getBoundingClientRect(); if (points.length) setAt(Math.min(points.length - 1, Math.max(0, Math.round(((e.clientX - b.left) / b.width) * (points.length - 1))))); }}
        onPointerLeave={() => setAt(null)} onBlur={() => setAt(null)}
        onKeyDown={(e) => { if (e.key === "ArrowLeft" || e.key === "ArrowRight") { e.preventDefault(); move(e.key === "ArrowLeft" ? -1 : 1); } }}>
        <line className="base" x1={0} x2={W} y1={H - 1} y2={H - 1} />
        {lines.map((d, i) => <path key={i} d={d} />)}
        {at !== null && <line className="cross" x1={x(at)} x2={x(at)} y1={0} y2={H} />}
      </svg>
      <div className="ends"><span>{points[0] && when(points[0].at)}</span><span>{t("Up to {0}", format(top))}</span></div>
    </figure>
  );
}
