import { memo, useState, type ReactNode } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { api, type Json } from "./api";
import type { Open } from "./App";
import { Btn } from "./components";
import { lines, target, tint } from "./github";
import { t } from "./i18n";
import { useRemote } from "./state";

/** An operation of the catalog on one repository, written `owner/name`. */
export const hub = <T,>(operation: string, name: string, params: Json = {}, body: unknown = null) => {
  const [owner, repo] = name.split("/");
  return api.cloud<T>("github", operation, { owner, repo, ...params }, body);
};

const SIZE = 50;
/** A list by pages. When it refreshes, what is on screen stays until all of it arrives. */
export function useList<T>(load: (page: { page: number; per_page: number }) => Promise<T[]>, deps: unknown[], everyMs?: number) {
  const [pages, setPages] = useState(1);
  const list = useRemote(async () => {
    const all = await Promise.all(Array.from({ length: pages }, (_, i) => load({ page: i + 1, per_page: SIZE })));
    return { items: all.flat(), more: all[all.length - 1].length === SIZE };
  }, [...deps, pages], everyMs);
  const next = list.data?.more ? <div className="more"><Btn kind="line" label={t("Load more")} disabled={list.loading} onClick={() => setPages(pages + 1)} /></div> : null;
  return { ...list, items: list.data?.items ?? null, next };
}

/** Opens a page of the internet after showing its whole address. */
export const visit = (open: Open, url: string) => open({ kind: "ask", ask: {
  title: t("Open this link?"), text: `${url}\n\n${t("Check that the address is the one you expect. It opens in your browser.")}`, action: t("Open"), calm: true, run: () => api.openLink(url),
} });

/** A text that anybody may have written: without HTML or pictures, and its links ask first. */
export const Text = memo(({ children, open, folder = "", enter }: { children: string; open: Open; folder?: string; enter?: (path: string) => void }) => (
  <div className="md">
    <Markdown remarkPlugins={[remarkGfm]} skipHtml disallowedElements={["img"]} urlTransform={(u) => u} components={{
      a: ({ href, children: c }) => {
        const to = target(href ?? "", folder);
        if (!to || ("path" in to && !enter)) return <span>{c}</span>;
        return <button type="button" className="link" title={href} onClick={() => ("url" in to ? visit(open, to.url) : enter!(to.path))}>{c}</button>;
      },
      pre: ({ children: c }) => <div className="snippet"><pre className="code">{c}</pre></div>,
    }}>{children}</Markdown>
  </div>
));

export interface Changed { filename: string; status: string; additions: number; deletions: number; patch?: string }
/** The files of a commit or a pull request. */
export function Changes({ files }: { files: Changed[] }) {
  return (
    <div className="changes">
      {files.map((f, i) => {
        const p = f.patch === undefined ? null : lines(f.patch);
        return (
          <details key={f.filename} open={i < 8}>
            <summary><span className="mono">{f.filename}</span><small className="plus">+{f.additions}</small><small className="minus">−{f.deletions}</small></summary>
            {p ? <pre className="code diff">{p.shown.map(([kind, text], n) => <div key={n} className={kind}>{text || " "}</div>)}{p.left > 0 && <div className="at">{t("{0} more lines. Open it in GitHub to see them.", p.left)}</div>}</pre>
              : <p className="note none">{t("Its change is not a text, or it is too long to show here.")}</p>}
          </details>
        );
      })}
    </div>
  );
}

export const State = ({ of: [cls, label], children }: { of: [string, string]; children?: ReactNode }) => <span className={`st ${cls}`}><i />{t(label)}{children}</span>;

/** A list where each thing has a title and what is worth knowing below it. */
export const Items = ({ children, className }: { children: ReactNode; className?: string }) => <ul className={`items ${className ?? ""}`}>{children}</ul>;
export function Item({ icon, title, hint, tags, note, end, enter }: { icon: ReactNode; title: string; hint?: string; tags?: ReactNode; note?: ReactNode; end?: ReactNode; enter: () => void }) {
  return (
    <li tabIndex={0} onClick={enter} onKeyDown={(e) => e.key === "Enter" && e.target === e.currentTarget && enter()}>
      {icon}
      <div><p title={hint ?? title}><b>{title}</b>{tags}</p>{note && <small>{note}</small>}</div>
      {end && <span className="end">{end}</span>}
    </li>
  );
}
export const Language = ({ name }: { name: string }) => <span className="lang"><i style={{ background: tint(name) }} />{name}</span>;
