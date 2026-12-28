import { createRoot } from "react-dom/client";
import "@xterm/xterm/css/xterm.css";
import "./styles.css";
import { App } from "./App";
import { init } from "./state";

const root = createRoot(document.getElementById("root")!);
init().then(
  () => root.render(<App />),
  (e) => root.render(<div className="empty"><h2>ServerSave</h2><p>{String(e?.detail ?? e)}</p></div>),
);
