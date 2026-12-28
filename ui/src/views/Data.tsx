import { save } from "@tauri-apps/plugin-dialog";
import { ArrowLeft, ArrowRight, Download, Eye, KeyRound, ListFilter, Play, Plus, Rows3, SquareTerminal, Square, Table2, Trash2, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, type DataAnswer, type DataColumn, type DataDetails, type DataEdit, type DataFilter, type DataGrid, type DataObject, type DataView, type Snapshot } from "../api";
import type { Open } from "../App";
import { Banner, Btn, Dialog, Empty, Loading, matches, Problem, Seg, Switch } from "../components";
import { bytes, dateTime, number, plural, t } from "../i18n";
import { csvOf, ends, field, saved, type Cell } from "../data";
import { fail, go, toast, useApp, useCount, useRemote, useUi, type Route } from "../state";
import { Toolbar } from "../toolbar";

type R = Extract<Route, { view: "data" }>;
interface Place { id: string; schema: string; name: string }

/** A change is in the server. The user is told whether this computer follows. */
const told = (copied: boolean) => toast("ok", t("Saved on the server"), copied ? t("The copy on this computer is being updated") : t("Copies are off, so the one on this computer does not change"));

function Value({ v, cut }: { v: Cell; cut?: boolean }) {
  return v === null ? <i className="null">NULL</i> : v === "" ? <i className="null">{t("empty")}</i> : <>{v}{cut && "…"}</>;
}

// ---------------------------------------------------------------- a row

type Typed = Record<string, Cell>;

function RowDialog({ at, d, grid, row, close, done }: { at: Place; d: DataDetails; grid: DataGrid; row: number | null; close: () => void; done: () => void }) {
  // Fixed when it opens: the list below can be read again meanwhile, and the same place would be another row.
  const [mark] = useState(() => (row === null ? null : grid.marks[row]));
  const may = row === null ? d.insert : d.update;
  const [old, setOld] = useState<Typed>(() => (row === null ? {} : Object.fromEntries(grid.columns.map((c, i) => [c, grid.rows[row][i]]))));
  const [typed, setTyped] = useState<Typed>({});
  const [reading, setReading] = useState(() => (row === null ? [] : grid.cut.filter(([r]) => r === row).map(([, c]) => grid.columns[c])));
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    // What was cut to fit in the list is read whole before anybody edits it.
    void (async () => {
      for (const c of reading) {
        const v = await api.dataCell(at.id, at.schema, at.name, mark!, c);
        setOld((o) => ({ ...o, [c]: v }));
        setReading((l) => l.filter((x) => x !== c));
      }
    })().catch(setError);
  }, []);
  const put = (c: DataColumn, text: Cell) => setTyped((o) => {
    const v = text === null ? null : ends(text, old[c.name] ?? null);
    const { [c.name]: _, ...rest } = o;
    return row !== null && v === old[c.name] ? rest : { ...rest, [c.name]: v };
  });
  const values = Object.entries(typed);
  const submit = async () => {
    const copied = await api.dataChange(at.id, at.schema, at.name, [mark ? { kind: "update", mark, values } : { kind: "insert", values }]);
    told(copied);
    close();
    done();
  };
  return (
    <Dialog wide title={row === null ? t("New row in {0}", at.name) : may ? t("Edit row of {0}", at.name) : t("Row of {0}", at.name)} close={close} submit={may ? submit : undefined}
      action={row === null ? t("Create") : t("Save")} disabled={reading.length > 0 || (row !== null && !values.length)}>
      {error !== null && <Problem error={error} />}
      <div className="columns">
        {d.columns.map((c) => {
          const changed = c.name in typed, v = changed ? typed[c.name] : old[c.name] ?? null;
          const waiting = reading.includes(c.name);
          const locked = !may || c.automatic || waiting;
          // In a new row, what is not written takes its default value.
          const hint = waiting ? t("Reading…") : row === null && !changed ? (c.automatic ? t("The database fills it") : c.default ? t("By default: {0}", c.default) : c.nullable ? "NULL" : t("Required")) : v === null ? "NULL" : "";
          const kind = field(c, v);
          return (
            <div key={c.name} className={changed ? "changed" : ""}>
              <label htmlFor={`c-${c.name}`} title={c.comment ?? undefined}><span>{c.key && <KeyRound size={12} />}{c.name}</span><small>{c.kind}</small></label>
              {kind === "choice"
                ? <select id={`c-${c.name}`} disabled={locked} value={v ?? ""} onChange={(e) => put(c, e.target.value)}>
                  <option value="" disabled>{hint || "NULL"}</option>{(c.options.length ? c.options : ["true", "false"]).map((x) => <option key={x}>{x}</option>)}</select>
                : kind === "long" ? <textarea id={`c-${c.name}`} disabled={waiting} readOnly={locked} rows={Math.min(10, Math.max(c.kind === "text" ? 1 : 3, (v ?? "").split("\n").length, Math.ceil((v ?? "").length / 80)))} value={v ?? ""} placeholder={hint} onChange={(e) => put(c, e.target.value)} />
                : <input id={`c-${c.name}`} type="text" disabled={waiting} readOnly={locked} value={v ?? ""} placeholder={hint} onChange={(e) => put(c, e.target.value)} />}
              {!locked && (c.nullable && v !== null ? <Btn label="NULL" onClick={() => put(c, null)} />
                : row === null && changed ? <Btn iconOnly icon={X} label={t("Leave it by default")} onClick={() => setTyped(({ [c.name]: _, ...rest }) => rest)} /> : <span />)}
            </div>
          );
        })}
      </div>
    </Dialog>
  );
}

// ---------------------------------------------------------------- lists of rows

function Cells({ g, sort, order, open, chosen, choose }: {
  g: DataGrid; sort?: [string, boolean] | null; order?: (column: string) => void; open?: (row: number) => void; chosen?: Set<number>; choose?: (rows: Set<number>) => void;
}) {
  const cut = new Set(g.cut.map(([r, c]) => `${r}:${c}`));
  const flip = (r: number) => { const next = new Set(chosen); if (!next.delete(r)) next.add(r); choose!(next); };
  return (
    <div className="cells">
      <table>
        <thead><tr>
          {choose && <th className="pick"><input type="checkbox" aria-label={t("Choose all")} checked={g.rows.length > 0 && chosen!.size === g.rows.length} onChange={(e) => choose(new Set(e.target.checked ? g.rows.keys() : []))} /></th>}
          {g.columns.map((c, i) => <th key={i} aria-sort={sort?.[0] === c ? (sort[1] ? "descending" : "ascending") : undefined}>
            {order ? <button className={`sorter ${sort?.[0] === c ? "on" : ""}`} onClick={() => order(c)}>{c}{sort?.[0] === c && (sort[1] ? " ↓" : " ↑")}</button> : c}</th>)}
        </tr></thead>
        <tbody>{g.rows.map((row, r) => (
          <tr key={r} className={`${open ? "click" : ""} ${chosen?.has(r) ? "on" : ""}`} tabIndex={open ? 0 : undefined} onClick={() => open?.(r)} onKeyDown={(e) => { if (open && e.key === "Enter" && e.target === e.currentTarget) open(r); }}>
            {choose && <td className="pick" onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={t("Choose row {0}", r + 1)} checked={chosen!.has(r)} onChange={() => flip(r)} /></td>}
            {row.map((v, c) => <td key={c} title={v !== null && v.length > 40 ? v.slice(0, 500) : undefined}><Value v={v} cut={cut.has(`${r}:${c}`)} /></td>)}
          </tr>
        ))}</tbody>
      </table>
      {!g.rows.length && <p className="note none">{t("There are no rows")}</p>}
    </div>
  );
}

function Pages({ skip, n, more, total, go: move }: { skip: number; n: number; more: boolean; total: string; go: (skip: number) => void }) {
  return (
    <div className="pages">
      <span className="note">{n > 0 && t("{0} to {1}", number(skip + 1), number(skip + n))}{total && ` · ${total}`}</span>
      <Btn iconOnly icon={ArrowLeft} label={t("Previous page")} disabled={!skip} onClick={() => move(Math.max(0, skip - 100))} />
      <Btn iconOnly icon={ArrowRight} label={t("Next page")} disabled={!more} onClick={() => move(skip + 100)} />
    </div>
  );
}

const ops: [DataFilter["op"], string][] = [["contains", "contains"], ["equal", "is equal to"], ["different", "is not"], ["less", "is less than"], ["more", "is more than"], ["empty", "is NULL"], ["filled", "is not NULL"]];
const bare = (op: DataFilter["op"]) => op === "empty" || op === "filled";

function Table({ at, o, open }: { at: Place; o?: DataObject; open: Open }) {
  const [tab, setTab] = useState<"rows" | "shape">("rows");
  const [view, setView] = useState<DataView>({ filters: [], sort: null, skip: 0 });
  const [draft, setDraft] = useState<DataFilter | null>(null);
  const [chosen, setChosen] = useState<Set<number>>(new Set());
  const [row, setRow] = useState<number | "new" | null>(null);
  const shape = useRemote(() => api.dataDescribe(at.id, at.schema, at.name), [at.id, at.schema, at.name]);
  const list = useRemote(() => api.dataRows(at.id, at.schema, at.name, view), [at.id, at.schema, at.name, view]);
  // Counted once the rows are here, so that they never wait for it.
  const ready = !!list.data;
  const count = useRemote(() => (ready ? api.dataCount(at.id, at.schema, at.name, view) : Promise.resolve(null)), [ready, list.data && view.filters]);
  const d = shape.data, g = list.data;
  useEffect(() => setChosen(new Set()), [g]);
  useCount(count.data ?? null);
  const again = () => { setChosen(new Set()); void list.again(); void count.again(); };
  const total = count.data != null ? plural(count.data, "1 row", "{0} rows") : !view.filters.length && o?.rows ? t("about {0} rows", number(o.rows)) : "";
  const filter = (filters: DataFilter[]) => setView({ ...view, filters, skip: 0 });
  const remove = () => {
    const marks = [...chosen].map((r) => g!.marks[r]);
    const follow = d!.used_by.filter(([, what]) => what === "cascade").map(([n]) => n), clear = d!.used_by.filter(([, what]) => what === "clear").map(([n]) => n);
    open({ kind: "ask", ask: {
      title: plural(marks.length, "Delete 1 row?", "Delete {0} rows?"), action: t("Delete"),
      text: [t("They are deleted from {0} on the server.", at.name), follow.length ? t("The rows that depend on them are deleted too, in: {0}", follow.join(", ")) : "", clear.length ? t("The rows that point to them lose that data, in: {0}", clear.join(", ")) : "",
        t("Earlier restore points keep them.")].filter(Boolean).join("\n\n"),
      run: async () => { told(await api.dataChange(at.id, at.schema, at.name, marks.map((mark): DataEdit => ({ kind: "delete", mark })))); again(); },
    } });
  };
  return (
    <section className="tableview">
      <Toolbar>
        {tab === "rows" && chosen.size > 0 && d?.delete && <Btn icon={Trash2} label={plural(chosen.size, "Delete 1 row", "Delete {0} rows")} onClick={remove} />}
        {d?.insert && <Btn icon={Plus} label={t("Add row")} onClick={() => setRow("new")} />}
      </Toolbar>
      <div className="logbar">
        <Seg value={tab} set={setTab} options={[["rows", t("Rows")], ["shape", t("Structure")]]} />
        {tab === "rows" && <>
          {view.filters.map((f, i) => <span className="tag" key={i}>{f.column} {t(ops.find(([k]) => k === f.op)![1])} {!bare(f.op) && `“${f.value}”`}
            <button type="button" aria-label={t("Remove filter")} onClick={() => filter(view.filters.filter((_, n) => n !== i))}><X size={13} /></button></span>)}
          {!draft && d && d.columns.length > 0 && <Btn icon={ListFilter} label={t("Filter")} onClick={() => setDraft({ column: d.columns[0].name, op: "contains", value: "" })} />}
          {g && <Pages skip={view.skip} n={g.rows.length} more={g.more} total={total} go={(skip) => setView({ ...view, skip })} />}
        </>}
      </div>
      {draft && tab === "rows" && <form className="logbar filter" onSubmit={(e) => { e.preventDefault(); filter([...view.filters, draft]); setDraft(null); }}>
        <select aria-label={t("Column")} value={draft.column} onChange={(e) => setDraft({ ...draft, column: e.target.value })}>{d!.columns.map((c) => <option key={c.name}>{c.name}</option>)}</select>
        <select aria-label={t("Condition")} value={draft.op} onChange={(e) => setDraft({ ...draft, op: e.target.value as DataFilter["op"] })}>{ops.map(([k, l]) => <option key={k} value={k}>{t(l)}</option>)}</select>
        {!bare(draft.op) && <input type="text" autoFocus aria-label={t("Value")} value={draft.value} onChange={(e) => setDraft({ ...draft, value: e.target.value })} />}
        <button type="submit" className="btn solid">{t("Apply")}</button><Btn label={t("Cancel")} onClick={() => setDraft(null)} />
      </form>}
      {shape.error !== null && <div className="logbar"><Problem error={shape.error} retry={shape.again} /></div>}
      {tab === "shape" ? d ? <Shape d={d} /> : shape.error === null && <Loading />
        : <>
          {list.error !== null && <div className="logbar"><Problem error={list.error} retry={list.again} /></div>}
          {d && g && !g.marks.length && g.rows.length > 0 && <div className="logbar"><p className="note">{t("These rows can only be read here, because they come from other tables.")}</p></div>}
          {g ? <Cells g={g} sort={view.sort} order={(c) => setView({ ...view, skip: 0, sort: view.sort?.[0] !== c ? [c, false] : view.sort[1] ? null : [c, true] })}
            open={d ? setRow : undefined} chosen={chosen} choose={d?.delete ? setChosen : undefined} /> : list.error === null && <Loading />}
        </>}
      {row !== null && d && <RowDialog at={at} d={d} grid={g ?? { columns: [], rows: [], marks: [], cut: [], more: false }} row={row === "new" ? null : row} close={() => setRow(null)} done={again} />}
    </section>
  );
}

function Shape({ d }: { d: DataDetails }) {
  const code = (title: string, list: string[]) => list.length > 0 && <><h3>{title}</h3><pre className="code box">{list.join("\n")}</pre></>;
  return (
    <div className="body shape">
      <table><thead><tr><th>{t("Column")}</th><th>{t("Type")}</th><th>{t("Can be NULL")}</th><th>{t("Default value")}</th><th className="hide-s">{t("Comment")}</th></tr></thead>
        <tbody>{d.columns.map((c) => <tr key={c.name}><td><div className="cell">{c.key && <KeyRound size={14} color="var(--folder)" aria-label={t("Primary key")} />}<span>{c.name}</span></div></td><td>{c.kind}</td>
          <td>{c.nullable ? t("Yes") : t("No")}</td><td title={c.default ?? undefined}>{c.default ?? (c.automatic ? t("The database fills it") : "")}</td><td className="hide-s" title={c.comment ?? undefined}>{c.comment}</td></tr>)}</tbody></table>
      {code(t("Rules and relations"), d.constraints.map(([n, x]) => `${n}: ${x}`))}
      {d.used_by.length > 0 && <><h3>{t("Tables that point to this one")}</h3><ul className="plain">{d.used_by.map(([n, what]) => <li key={n + what}>{n} <span className="note">
        {what === "cascade" ? t("its rows are deleted together") : what === "clear" ? t("its rows lose the reference") : t("it prevents deleting rows in use")}</span></li>)}</ul></>}
      {code(t("Indexes"), d.indexes)}
      {code(t("Triggers"), d.triggers)}
      {d.definition && code(t("Query of the view"), [d.definition])}
    </div>
  );
}

// ---------------------------------------------------------------- restore points

function Saved({ id, snapshot, table }: { id: string; snapshot: string; table: string }) {
  const [skip, setSkip] = useState(0);
  const { data: g, error, again } = useRemote(() => api.dataSaved(id, snapshot, table, skip), [id, snapshot, table, skip]);
  return (
    <section className="tableview">
      <div className="logbar"><p className="note">{t("What was in the table when the copy was made. It can only be read.")}</p>
        {g && <Pages skip={skip} n={g.rows.length} more={g.more} total="" go={setSkip} />}</div>
      {error !== null && <div className="logbar"><Problem error={error} retry={again} /></div>}
      {g ? <Cells g={g} /> : error === null && <Loading />}
    </section>
  );
}

// ---------------------------------------------------------------- SQL

/** What was written in each console, while ServerSave is open. */
const written: Record<string, string> = {};

function Sql({ id, name, open }: { id: string; name: string; open: Open }) {
  const [sql, setSql] = useState(written[id] ?? "");
  const [write, setWrite] = useState(false);
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<DataAnswer | null>(null);
  const [error, setError] = useState<unknown>(null);
  const area = useRef<HTMLTextAreaElement>(null);
  useEffect(() => { written[id] = sql; }, [sql]);
  useCount(null);
  const run = async (text: string) => {
    setBusy(true);
    setError(null);
    setAnswer(null);
    try {
      const a = await api.dataQuery(id, text, write);
      setAnswer(a);
      if (write && !a.undone) told(a.copied);
    } catch (e) { setError(e); } finally { setBusy(false); }
  };
  const start = () => {
    const el = area.current!;
    // Like other tools do: with something selected, only that.
    const text = (el.selectionStart !== el.selectionEnd ? sql.slice(el.selectionStart, el.selectionEnd) : sql).trim();
    if (!text || busy) return;
    if (!write) return void run(text);
    open({ kind: "ask", ask: { title: t("Run it on {0}?", name), text: `${text.length > 1500 ? `${text.slice(0, 1500)}…` : text}\n\n${t("It can change the database of the server, and what it changes cannot be undone from here.")}`, action: t("Run"), run: async () => { void run(text); } } });
  };
  const keep = async (g: DataGrid, i: number) => {
    const path = await save({ defaultPath: `${name.replace(/[\\/:*?"<>|]/g, "_")} ${i + 1}.csv`, filters: [{ name: "CSV", extensions: ["csv"] }] });
    if (!path) return;
    await api.saveText(path, csvOf(g.columns, g.rows));
    toast("ok", t("Saved"), path);
  };
  return (
    <section className="tableview sql">
      <textarea ref={area} className="code edit" spellCheck={false} wrap="off" autoFocus aria-label={t("SQL query")} placeholder={"SELECT * FROM …"} value={sql} onChange={(e) => setSql(e.target.value)}
        onKeyDown={(e) => { if (e.ctrlKey && e.key === "Enter") { e.preventDefault(); start(); } }} />
      <div className="logbar">
        {busy ? <Btn kind="line" icon={Square} label={t("Stop")} onClick={() => api.dataCancel(id)} /> : <Btn kind="solid" icon={Play} label={t("Run")} disabled={!sql.trim()} onClick={start} />}
        <span className="note grow">{busy ? t("Running…") : answer ? t("Finished in {0} s", number(Math.max(0.1, Math.round(answer.seconds * 10) / 10))) : t("Ctrl+Enter also runs it. With text selected, only that part.")}</span>
        <label className="check"><span>{t("Allow changes")}</span><Switch on={write} set={setWrite} label={t("Allow changes")} /></label>
      </div>
      <div className="answers">
        {error !== null && <Problem error={error} />}
        {!write && error !== null && (error as { detail?: string }).detail?.match(/25006|25001/) && <p className="note">{t("This query changes data. Turn on “Allow changes” to run it.")}</p>}
        {answer?.undone && <Banner warn title={t("Nothing was saved")} text={t("The query began a transaction and did not finish it with COMMIT, so it was undone.")} />}
        {answer?.results.map((r, i) => r.grid ? (
          <div key={i}>
            <div className="logbar"><span className="note grow">{r.grid.more ? t("The first {0} rows", number(r.grid.rows.length)) : plural(r.grid.rows.length, "1 row", "{0} rows")}</span><Btn icon={Download} label={t("Export CSV")} onClick={() => keep(r.grid!, i)} /></div>
            <Cells g={r.grid} />
          </div>
        ) : <p key={i} className="note">{r.affected ? plural(r.affected, "1 row affected", "{0} rows affected") : t("Done")}</p>)}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------- the page

function Side({ r, points, name, found }: { r: R; points: Snapshot[]; name: string; found: (all: DataObject[]) => void }) {
  const { query } = useUi();
  const [parts, setParts] = useState(false);
  const live = useRemote(() => (r.snapshot ? Promise.resolve([]) : api.dataObjects(r.id)), [r.id, r.snapshot]);
  const copy = useRemote(() => (r.snapshot ? api.tablesIn(r.id, r.snapshot) : Promise.resolve([])), [r.id, r.snapshot]);
  const from = r.snapshot ? copy : live;
  useEffect(() => { if (live.data) found(live.data); }, [live.data]);
  const pieces = live.data?.filter((o) => o.part).length ?? 0;
  const tables = live.data?.filter((o) => (parts || !o.part) && matches(query, o.name, o.schema)) ?? [];
  const schemas = [...new Set(tables.map((o) => o.schema))];
  return (
    <nav className="folders" aria-label={t("Tables")}>
      <select aria-label={t("What to look at")} value={r.snapshot ?? ""} onChange={(e) => go({ view: "data", id: r.id, snapshot: e.target.value || undefined })}>
        <option value="">{t("On the server, now")}</option>
        {points.map((p) => <option key={p.id} value={p.id}>{t("Copy of {0}", dateTime(p.at))}</option>)}
      </select>
      {!r.snapshot && <button className={r.sql ? "on" : ""} onClick={() => go({ view: "data", id: r.id, sql: true })}><SquareTerminal size={16} color="var(--green)" /><span>{t("SQL query")}</span></button>}
      {from.error !== null && <Problem error={from.error} retry={from.again} />}
      {from.loading && !from.data?.length && <Loading />}
      {schemas.map((s) => <div key={s}>
        {(schemas.length > 1 || s !== "public") && <h3>{s}</h3>}
        {tables.filter((o) => o.schema === s).map((o) => (
          <button key={o.name} className={r.table === o.name && r.schema === s ? "on" : ""} title={o.size ? `${o.name}, ${bytes(o.size)}` : o.name} onClick={() => go({ view: "data", id: r.id, schema: s, table: o.name })}>
            {o.kind === "table" ? <Table2 size={16} color="var(--blue)" /> : <Eye size={16} color="var(--violet)" />}<span>{o.name}</span>{o.rows !== null && <small>{number(o.rows)}</small>}</button>
        ))}
      </div>)}
      {pieces > 0 && <button onClick={() => setParts(!parts)}><Rows3 size={16} /><span>{parts ? t("Hide the pieces of tables") : plural(pieces, "Show 1 piece of a table", "Show {0} pieces of tables")}</span></button>}
      {copy.data?.filter(([n]) => matches(query, saved(n))).map(([n, rows]) => (
        <button key={n} className={r.table === n ? "on" : ""} title={saved(n)} onClick={() => go({ view: "data", id: r.id, snapshot: r.snapshot, table: n })}><Table2 size={16} color="var(--blue)" /><span>{saved(n)}</span><small>{number(rows)}</small></button>
      ))}
      {from.data && !from.loading && !from.data.length && <p className="note">{t("{0} has no tables", name)}</p>}
    </nav>
  );
}

export function DataPage({ r, open }: { r: R; open: Open }) {
  const db = useApp().config.databases.find((x) => x.id === r.id);
  const status = useApp().statuses[`db:${r.id}`];
  const points = useRemote(() => api.snapshots({ kind: "database", id: r.id }), [r.id, status?.last_change]);
  const [objects, setObjects] = useState<DataObject[]>([]);
  useEffect(() => { if (points.error !== null) fail(points.error); }, [points.error]);
  if (!db) return null;
  return (
    <div className="data">
      <Side r={r} points={points.data ?? []} name={db.name} found={setObjects} />
      {r.sql ? <Sql key={r.id} id={r.id} name={db.name} open={open} />
        : r.table && r.snapshot ? <Saved key={r.snapshot + r.table} id={r.id} snapshot={r.snapshot} table={r.table} />
        : r.table ? <Table key={`${r.schema}.${r.table}`} at={{ id: r.id, schema: r.schema!, name: r.table }} o={objects.find((o) => o.name === r.table && o.schema === r.schema)} open={open} />
        : <div className="reader none"><Empty icon={Table2} color="var(--blue)" title={t("Choose a table")} text={t("What you change here is changed on the server, and then in the copy of this computer.")} /></div>}
    </div>
  );
}
