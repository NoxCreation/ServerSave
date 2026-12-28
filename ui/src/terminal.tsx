import { Channel, invoke } from "@tauri-apps/api/core";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import { useEffect, useRef, useState } from "react";
import { Btn } from "./components";
import { errorText, t } from "./i18n";
import { closeTab, useUi, type Tab } from "./state";

const theme = {
  background: "#12181e", foreground: "#dfe5ea", cursor: "#ff7a4d", selectionBackground: "#31506e",
  black: "#1b2229", red: "#f0727b", green: "#74c578", yellow: "#f5c453", blue: "#5aabf5", magenta: "#ad92f0", cyan: "#3cc8ac", white: "#dfe5ea",
  brightBlack: "#83909c", brightRed: "#ff939a", brightGreen: "#93dc97", brightYellow: "#ffd87d", brightBlue: "#84c1f9", brightMagenta: "#c6b1f7",
  brightCyan: "#66dcc4", brightWhite: "#ffffff",
};

function Session({ tab, shown }: { tab: Tab; shown: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal>(null);
  const fit = useRef<FitAddon>(null);
  const [run, setRun] = useState(0);
  const [end, setEnd] = useState<string | null>(null);

  useEffect(() => {
    const x = new Terminal({
      theme, fontFamily: '"Cascadia Mono", Consolas, monospace', fontSize: 13.5, lineHeight: 1.2, cursorBlink: true, scrollback: 10000,
    });
    const f = new FitAddon();
    x.loadAddon(f);
    x.open(box.current!);
    f.fit();
    term.current = x;
    fit.current = f;
    // Windows habits: Ctrl+C copies only when there is a selection; otherwise it interrupts.
    x.attachCustomKeyEventHandler((e) => {
      if (e.type !== "keydown" || !e.ctrlKey) return true;
      const k = e.key.toLowerCase();
      if (k === "c" && (e.shiftKey || x.hasSelection())) {
        void navigator.clipboard.writeText(x.getSelection());
        x.clearSelection();
        e.preventDefault();
        return false;
      }
      return k !== "v"; // The browser pastes through its own event.
    });
    return () => x.dispose();
  }, []);

  useEffect(() => {
    const x = term.current!;
    // A fresh identifier per attempt keeps a late message of the previous one out of this session.
    const id = crypto.randomUUID();
    let open = true;
    setEnd(null);
    x.reset();
    x.write(`\x1b[90m${t("Connecting…")}\x1b[0m\r`);
    let first = true;
    const output = new Channel<ArrayBuffer>();
    output.onmessage = (data) => {
      if (!open) return;
      if (data.byteLength === 0) {
        open = false;
        setEnd(t("Session ended"));
        return;
      }
      if (first) x.write("\x1b[2K");
      first = false;
      x.write(new Uint8Array(data));
    };
    const send = (cmd: string, args: object) => invoke(cmd, { id, ...args }).catch(() => {});
    const ready = invoke("term_open", { id, serverId: tab.serverId, what: tab.what, cols: x.cols, rows: x.rows, output }).then(
      // The size may have changed while connecting; a tab closed meanwhile must not leave a session behind.
      () => (open ? send("term_resize", { cols: x.cols, rows: x.rows }) : send("term_close", {})),
      (e) => {
        if (!open) return;
        open = false;
        const { title, detail } = errorText(e);
        x.write("\x1b[2K\r");
        setEnd(`${title}. ${detail}`);
      },
    );
    const a = x.onData((data) => open && send("term_write", { data }));
    const b = x.onResize(({ cols, rows }) => open && send("term_resize", { cols, rows }));
    return () => {
      const live = open;
      open = false;
      a.dispose();
      b.dispose();
      if (live) void ready.then(() => send("term_close", {}));
    };
  }, [run]);

  useEffect(() => {
    if (!shown) return;
    const o = new ResizeObserver(() => fit.current?.fit());
    o.observe(box.current!);
    term.current?.focus();
    return () => o.disconnect();
  }, [shown]);

  return (
    <div className={`term ${shown ? "" : "hidden"}`}>
      <div ref={box} style={{ height: "100%" }} />
      {end && (
        <div className="over" role="status">
          <span>{end}</span>
          <Btn kind="solid" label={t("Reconnect")} onClick={() => { setRun(run + 1); term.current?.focus(); }} />
          <Btn label={t("Close")} onClick={() => closeTab(tab.id)} />
        </div>
      )}
    </div>
  );
}

/** Every session stays mounted, so switching views never interrupts one. */
export function Terminals({ current }: { current: string | null }) {
  const { tabs } = useUi();
  return <div className="terms">{tabs.map((x) => <Session key={x.id} tab={x} shown={x.id === current} />)}</div>;
}
