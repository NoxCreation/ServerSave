/** What changes between two versions of a file, line by line. */
export type Line = { mark: " " | "+" | "-"; text: string };

export function diff(before: string, after: string): Line[] {
  const [a, b] = [before, after].map((s) => s.replace(/\r/g, "").replace(/\n$/, "").split("\n"));
  // Longest common part from each position to the end.
  const best = Array.from({ length: a.length + 1 }, () => new Uint16Array(b.length + 1));
  for (let i = a.length - 1; i >= 0; i--)
    for (let j = b.length - 1; j >= 0; j--) best[i][j] = a[i] === b[j] ? best[i + 1][j + 1] + 1 : Math.max(best[i + 1][j], best[i][j + 1]);
  const out: Line[] = [];
  let [i, j] = [0, 0];
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) { out.push({ mark: " ", text: a[i] }); i++; j++; }
    else if (i < a.length && (j === b.length || best[i + 1][j] >= best[i][j + 1])) out.push({ mark: "-", text: a[i++] });
    else out.push({ mark: "+", text: b[j++] });
  }
  return out;
}

/** The names that the zone of a domain could have, the longest first. */
export const zones = (domain: string) => {
  const parts = domain.split(".");
  return parts.slice(0, -1).map((_, i) => parts.slice(i).join("."));
};
