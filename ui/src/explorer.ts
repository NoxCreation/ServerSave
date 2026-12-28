// Where each server was left in the explorer, until ServerSave closes.
const last = new Map<string, string>();

export const folderOf = (server: string) => last.get(server) ?? "/";
export const remember = (server: string, path: string) => void last.set(server, path);
/** For a folder that no longer exists: the explorer starts again at the top. */
export function forget(server: string, path: string) {
  if (last.get(server) === path) last.delete(server);
}

export const consoleTitle = (server: string, path: string) => `${server}: ${path.split("/").filter(Boolean).pop() ?? "/"}`;
