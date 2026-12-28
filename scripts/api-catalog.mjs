// Turns the official OpenAPI definitions into the small operation catalogs the app embeds.
//   https://raw.githubusercontent.com/hostinger/api/main/openapi.json
//   https://raw.githubusercontent.com/cloudflare/api-schemas/main/openapi.json
//   https://raw.githubusercontent.com/github/rest-api-description/main/descriptions/api.github.com/api.github.com.json
// Usage: node scripts/api-catalog.mjs <hostinger.json> <cloudflare.json> <github.json>. A "-" leaves that catalog as it is.
import { readFileSync, writeFileSync } from "node:fs";

const METHODS = ["get", "post", "put", "patch", "delete"];
const CLOUDFLARE = [
  /^\/user$/, /^\/accounts(\/\{account_id\})?$/, /^\/accounts\/\{account_id\}\/(members|roles|subscriptions)\b/, /^\/accounts\/\{account_id\}\/audit_logs$/,
  /^\/accounts\/\{account_id\}\/(cfd_tunnel|registrar|email\/routing|pages\/projects|r2\/buckets)\b/,
  /^\/accounts\/\{account_id\}\/workers\/(scripts|domains)$/,
  /^\/zones(\/\{zone_id\})?$/,
  /^\/zones\/\{zone_id\}\/(activation_check|available_plans|dns_records|dnssec|dns_settings|settings|purge_cache|email\/routing|pagerules|ssl|rulesets|hold|subscription|workers\/routes|firewall\/access_rules|page_shield$)\b/,
];
// Creates, returns or replaces something that gives access. The assistant never sees these operations.
const SECRET_PATH = /password|reveal|auth-code|\/tokens?\b|\/keys\b|secret|credential|custom_certificates|api-key|login[-/]?link|upload-?url|\/management$|upload[-_]token/i;
const SECRET_NAME = /^(.*_)?(password|secret|private_key|auth_?code|api_?key|access_?key|token|passphrase|authorization)$/i;
// Costs money, interrupts a service or cannot be undone.
const DANGER = /purchase|order|\/renew$|\/upgrade$|\/claim|transfer|\/move\/|recreate|restore|reset|\/stop$|\/restart$|\/down$|recovery|payment|auto-renewal\/disable|\/setup$|nameservers|domain-lock|\/move$|\/subscriptions?(\/\{\w+\})?$|\/action\/append$|\/registrations$|\/gpu\/v1\/(llm-)?instances$|\/batch$|\/members(\/\{\w+\})?$|\/ssh-keys$|\/ssh\/keys$|\/deactivate\/|firewalls\/.*\/disable$|\/domains\/managed$|\/lifecycle$/i;
const REPLACES_ALL = /firewall\/\{\w+\}\/rules$/;
const READ_POST = /\/(availability|estimate|validate|alternatives-from-[a-z]+)$/;

// GitHub. Left out: what belongs to an enterprise, what only an app can call, and products such as Copilot or Codespaces.
const GITHUB_TAGS = "actions activity checks code-scanning dependabot dependency-graph gists git gitignore issues licenses orgs packages projects pulls rate-limit reactions repos search secret-scanning security-advisories teams users".split(" ");
const GITHUB_LEFT_OUT = /^\/(enterprises|organizations\/)|\/(attestations|insights|installations?|hovercard)\b|\/artifacts\/(metadata|\{subject_digest\})|\/properties\/|personal-access-token|deprecations|docker\/conflicts|custom-patterns|issue-field|\/codeql\/variant-analyses/;
const FOR_APPS = /Only GitHub Apps can use|must use a \[JWT|authenticated GitHub App must/;
/** What GitHub adds to the rules of the other services. */
const github = {
  // `/feeds` answers with addresses that carry a token, and deliveries with signed requests.
  secret: /\/\w+_keys\b|jitconfig|^\/feeds$|\/hooks\/.*deliveries/,
  // Part of every repository. The app takes it out of the answers.
  harmless: /^temp_clone_token$/,
  read: /\/generate-notes$/,
  // Reading a file is described with a body that has nothing in it.
  emptyGets: true,
  // Merges, visibility, moves, who can enter, what protects a branch, what a workflow may do, and what costs money.
  danger: /\/merges?$|\/merge-async$|\/merge-upstream$|\/update-branch$|\/transfer$|\/rename$|\/protection\b|\/rulesets\b|\/environments\b|\/actions\/(permissions|policies|oidc|runner-groups|hosted-runners)\b|\/actions\/runs\/.*(approve|pending_deployments|deployment_protection_rule)$|\/runners\/.*\/labels$|\/collaborators\/|outside_collaborators|\/memberships\b|\/members\/|\/public_members\/|\/invitations\b|repository_invitations|organization-roles|\/teams\b|repository-access|\/pages$|\/visibility$|\/user\/emails$|\/immutable-releases|\/security-advisories|\/hooks$|\/hooks\/\{\w+\}(\/config)?$|^\/gists$|^\/orgs\/\{org\}$/,
  // These can force, archive, or change who sees it, depending on their data.
  patch: /^\/gists\/\{gist_id\}$|^\/repos\/\{owner\}\/\{repo\}$|\/git\/refs\//,
};

function build(file, keep, more = {}) {
  const doc = JSON.parse(readFileSync(file, "utf8"));
  const resolve = (x) => {
    for (let i = 0; x?.$ref && i < 20; i++) x = x.$ref.slice(2).split("/").reduce((n, k) => n?.[k.replaceAll("~1", "/").replaceAll("~0", "~")], doc);
    return x ?? {};
  };
  const merged = (x) => {
    x = resolve(x);
    if (!x.allOf) return x;
    return x.allOf.map(merged).reduce((a, b) => ({ ...a, ...b, properties: { ...a.properties, ...b.properties }, required: [...(a.required ?? []), ...(b.required ?? [])] }), { ...x, allOf: undefined });
  };
  const short = (s) => (s ? s.replace(/\s+/g, " ").trim().slice(0, 140) : undefined);
  const slim = (x, depth = 0) => {
    x = merged(x);
    const any = x.oneOf ?? x.anyOf;
    if (any && !x.properties) return depth > 3 ? {} : { anyOf: any.slice(0, 6).map((o) => slim(o, depth + 1)) };
    const out = { type: x.type, description: short(x.description), enum: x.enum?.slice(0, 40), example: typeof x.example === "object" ? undefined : x.example };
    if (depth < 5 && x.properties) {
      const names = Object.entries(x.properties).filter(([, p]) => !resolve(p).readOnly);
      out.properties = Object.fromEntries(names.map(([k, p]) => [k, slim(p, depth + 1)]));
      if (x.required?.length) out.required = [...new Set(x.required)];
    }
    if (depth < 5 && x.items) out.items = slim(x.items, depth + 1);
    return out;
  };
  const secret = (x, depth = 0) => {
    if (depth > 7) return false;
    x = merged(x);
    return Object.entries(x.properties ?? {}).some(([k, p]) => (SECRET_NAME.test(k) && !more.harmless?.test(k) && !["object", "boolean"].includes(merged(p).type)) || secret(p, depth + 1))
      || [...(x.oneOf ?? []), ...(x.anyOf ?? []), ...(x.items ? [x.items] : [])].some((o) => secret(o, depth + 1));
  };
  const ops = [];
  for (const [path, item] of Object.entries(doc.paths)) {
    for (const m of METHODS) {
      const o = item[m];
      if (!o || o.deprecated || !keep(path, o)) continue;
      const body = resolve(o.requestBody).content;
      const json = body?.["application/json"]?.schema;
      if (body && !json && !(m === "get" && more.emptyGets)) continue; // File uploads.
      const ok = Object.entries(o.responses ?? {}).filter(([s]) => s.startsWith("2")).map(([, r]) => resolve(r).content?.["application/json"]?.schema);
      const params = [...(item.parameters ?? []), ...(o.parameters ?? [])].map(resolve).filter((p) => p.in === "path" || p.in === "query");
      ops.push({
        id: o.operationId ?? `${m}${path}`.replace(/[^a-z0-9]+/gi, "-"),
        method: m.toUpperCase(), path, title: short(o.summary ?? path), group: o.tags?.[0] ?? "",
        about: short(more.about ? more.about(o.description ?? "") : o.description?.split("\n")[0]),
        risk: m === "get" || READ_POST.test(path) || more.read?.test(path) ? "read" : m === "delete" || DANGER.test(path) || more.danger?.test(path) || (m === "patch" && more.patch?.test(path)) || (m === "put" && REPLACES_ALL.test(path)) || /purchase/i.test(o.summary ?? "") ? "danger" : "change",
        secret: SECRET_PATH.test(path) || !!more.secret?.test(path) || (json ? secret(json) : false) || ok.some((s) => s && secret(s)),
        params: params.map((p) => { const s = merged(p.schema); return { name: p.name, in: p.in, required: !!p.required, type: s.type ?? "string", enum: s.enum, about: short(p.description ?? s.description) }; }),
        body: json ? slim(json) : undefined,
      });
    }
  }
  const seen = new Set();
  for (const o of ops) { if (seen.has(o.id)) throw new Error(`Duplicate operation ${o.id}`); seen.add(o.id); }
  return ops;
}

// The first line of prose, without the marks of a notice or of a link.
github.about = (text) => text.split("\n").find((l) => l.trim() && !/^[>#]/.test(l))?.replace(/\[([^\]]*)\]\([^)]*\)/g, "$1");

for (const [i, [name, keep, more]] of [
  ["hostinger", () => true], ["cloudflare", (p) => CLOUDFLARE.some((r) => r.test(p))],
  ["github", (p, o) => GITHUB_TAGS.includes(o.tags?.[0]) && !GITHUB_LEFT_OUT.test(p) && !FOR_APPS.test(o.description ?? ""), github],
].entries()) {
  const file = process.argv[2 + i];
  if (!file || file === "-") continue;
  const ops = build(file, keep, more);
  writeFileSync(new URL(`../crates/core/src/cloud/${name}.json`, import.meta.url), "[\n" + ops.map((o) => JSON.stringify(o)).join(",\n") + "\n]\n");
  const count = (f) => ops.filter(f).length;
  console.log(name, ops.length, "read", count((o) => o.risk === "read"), "change", count((o) => o.risk === "change"), "danger", count((o) => o.risk === "danger"), "secret", count((o) => o.secret));
}
