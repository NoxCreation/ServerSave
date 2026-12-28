import { Copy, FileText, FolderClosed, Link2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api, type FileEntry } from "../api";
import { Btn, Empty, Loading, matches, Problem } from "../components";
import { bytes, dateTime, plural, t } from "../i18n";
import { go, toast, useCount, useRemote, useUi, type Route } from "../state";

type R = Extract<Route, { view: "snapshot" }>;

function Viewer({ serverId, file }: { serverId: string; file: FileEntry }) {
  const { data, error, loading } = useRemote(async () => ({ text: file.blob ? await api.readFile(serverId, file.blob) : null }), [serverId, file.blob]);
  return (
    <>
      <header>
        <div title={file.path}>{file.path.split("/").pop()}<p className="note">{file.kind === "g" ? bytes(file.size) : `${bytes(file.size)}, ${file.mode.toString(8)} ${file.user}:${file.group}, ${dateTime(file.mtime * 1000)}`}</p></div>
        {data?.text && <Btn iconOnly icon={Copy} label={t("Copy")} onClick={async () => { await navigator.clipboard.writeText(data.text!); toast("ok", t("Copied")); }} />}
      </header>
      {error !== null ? <Problem error={error} /> : file.target ? <Empty icon={Link2} color="var(--blue)" title={t("Link to {0}", file.target)} />
        : loading ? <Loading /> : data?.text != null ? <pre className="code">{data.text}</pre>
        : <Empty icon={FileText} color="var(--faint)" title={t("This file is not text or is too large to show")} />}
    </>
  );
}

export function SnapshotBrowser({ r }: { r: R }) {
  const { query } = useUi();
  const { data, error } = useRemote(() => api.filesIn(r.id, r.snapshot), [r.id, r.snapshot]);
  const [file, setFile] = useState<FileEntry | null>(null);
  useEffect(() => setFile(null), [r.path]);

  const { folders, files } = useMemo(() => {
    const folders = new Map<string, number>();
    const files: FileEntry[] = [];
    for (const e of data?.entries ?? []) {
      if (!e.path.startsWith(r.path + "/")) continue;
      const rest = e.path.slice(r.path.length + 1);
      // Searching looks in every subfolder.
      if (query.trim()) {
        if (matches(query, rest)) files.push(e);
        continue;
      }
      const cut = rest.indexOf("/");
      if (cut < 0) files.push(e);
      else folders.set(rest.slice(0, cut), (folders.get(rest.slice(0, cut)) ?? 0) + 1);
    }
    return { folders: [...folders].sort((a, b) => a[0].localeCompare(b[0])), files };
  }, [data, r.path, query]);
  useCount(data ? folders.length + files.length : null);

  if (error !== null) return <div className="body"><Problem error={error} /></div>;
  if (!data) return <div className="body"><Loading /></div>;
  const enter = (name: string) => go({ ...r, path: `${r.path}/${name}` });
  const label = (name: string) => (!r.path && name === "docker-definitions" ? t("Docker definitions") : name);
  return (
    <div className="body flush">
      <div className="browser">
        <div>
          {folders.length + files.length === 0 && <Empty title={query ? t("Nothing matches “{0}”", query) : t("This folder is empty")} />}
          <table><tbody>
            {folders.map(([name, n]) => (
              <tr key={name} className="click" tabIndex={0} onClick={() => enter(name)} onKeyDown={(e) => e.key === "Enter" && enter(name)}>
                <td><div className="cell"><FolderClosed size={18} color="var(--folder)" fill="var(--folder)" fillOpacity={0.3} /><span>{label(name)}</span></div></td>
                <td className="num">{plural(n, "1 file", "{0} files")}</td>
              </tr>
            ))}
            {files.map((f) => (
              <tr key={f.path} className={`click ${file === f ? "on" : ""}`} tabIndex={0} onClick={() => setFile(f)} onKeyDown={(e) => e.key === "Enter" && setFile(f)}>
                <td title={f.path}><div className="cell">{f.target ? <Link2 size={18} color="var(--blue)" /> : <FileText size={18} color="var(--soft)" />}
                  <span>{query ? f.path.slice(r.path.length + 1) : f.path.split("/").pop()}</span></div></td>
                <td className="num">{f.target ? "" : bytes(f.size)}</td>
              </tr>
            ))}
          </tbody></table>
        </div>
        <div className="view">
          {file ? <Viewer key={file.path} serverId={r.id} file={file} /> : <Empty icon={FileText} color="var(--faint)" title={t("Select a file to see its content")} />}
        </div>
      </div>
    </div>
  );
}
