import assert from "node:assert/strict";
import { test } from "node:test";
import { answer, append, find, listens, locations, parse, remove, servers, setArgs, setText, setValue, site, value, written } from "./nginx.ts";

const text = `# Shop; { not a block
server {
    listen 80;
    listen [::]:80;
    server_name shop.dev www.shop.dev; # main
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name shop.dev;
    add_header X-A "a; } \\"b\\"";
    location ~ \\.php$ {
        fastcgi_pass unix:/run/php.sock;
    }
    location / {
        proxy_pass http://127.0.0.1:3000;  # app
    }
}
`;
const read = (s: string) => servers(parse(s)!);

test("reads servers, ports and what they answer", () => {
  const [a, b] = read(text);
  assert.equal(value(find(a, "server_name")), "shop.dev www.shop.dev");
  assert.deepEqual(listens(a), [{ port: 80, tls: false, socket: false }]);
  assert.deepEqual(listens(b), [{ port: 443, tls: true, socket: false }]);
  assert.equal(value(answer(a)), "301 https://$host$request_uri");
  assert.deepEqual(locations(b).map((l) => [value(l), value(answer(l))]), [["~ \\.php$", "unix:/run/php.sock"], ["/", "http://127.0.0.1:3000"]]);
  assert.equal(find(b, "add_header")!.args[1].text, 'a; } "b"');
  assert.equal(read("http {\n server { listen 127.0.0.1:8080; }\n}").length, 1);
});

test("changes one value and leaves the rest as it was written", () => {
  const to = answer(locations(read(text)[1])[1])!;
  assert.equal(setArgs(text, to, ["http://127.0.0.1:4000"]), text.replace(":3000", ":4000"));
  const name = find(read(text)[0], "server_name")!;
  assert.equal(setArgs(text, name, ["shop.dev"]), text.replace("shop.dev www.shop.dev;", "shop.dev;"));
  const header = find(read(text)[1], "add_header")!;
  assert.equal(setArgs(text, header, ["X-B", header.args[1].text]), text.replace("X-A", "X-B"));
});

test("typing never reaches the next directive", () => {
  const start = `server {
    server_name a.dev;
    # only the office
    deny all;
    root /srv;
    location / {
        return 200 "hello  big world";
    }
}
`;
  const names = (s: string) => JSON.stringify(servers(parse(s)!).map((d) => [d.children.map((c) => c.name), locations(d).map((l) => l.children.map((c) => c.name))]));
  const pick = [(d: string) => find(read(d)[0], "server_name")!, (d: string) => find(read(d)[0], "root")!, (d: string) => locations(read(d)[0])[0], (d: string) => answer(locations(read(d)[0])[0])!];
  for (const want of ["~^www\\.a$", "/srv\\x", "~ \\.php$", "a\\\\", "~ ^/(a{2}|b)$", 'x "y z" w', "'open", "a;b", "a } b", "x #y", "${host", "$host/${x}/"]) {
    for (const at of pick) {
      let s = start;
      for (let i = 1; i <= want.length; i++) {
        s = setText(s, at(s), want.slice(0, i));
        assert.equal(names(s), names(start), want.slice(0, i));
        assert.match(s, /# only the office\n {4}deny all;\n/);
      }
      if (want.startsWith("~ \\.") || want.startsWith("~^") || want.startsWith("x \"")) assert.equal(written(s, at(s)), want);
    }
  }
  const text = pick[3](start);
  assert.equal(setText(start, text, written(start, text)), start);
  assert.equal(setText(start, text, '200 "hello  big world!"'), start.replace("world", "world!"));
});

test("adds and removes with the indentation of the file", () => {
  const added = setValue(text, read(text)[1], "client_max_body_size", "20m");
  assert.match(added, /\n    }\n    client_max_body_size 20m;\n}\n$/);
  assert.equal(setValue(added, read(added)[1], "client_max_body_size", ""), text);
  const place = append(text, read(text)[1], ["location /api {", "    proxy_pass http://127.0.0.1:1;", "}"]);
  assert.equal(locations(read(place)[1]).length, 3);
  assert.equal(remove(place, locations(read(place)[1])[2]), text);
  const windows = text.replaceAll("\n", "\r\n");
  assert.ok(!/[^\r]\n/.test(setValue(windows, read(windows)[0], "client_max_body_size", "1m")));
});

test("refuses what it cannot read completely", () => {
  for (const bad of ["server {", "server { listen 80 }", "}", "listen 80", "location / { content_by_lua_block { x() } }"]) assert.equal(parse(bad), null, bad);
  assert.deepEqual(parse("# only a comment"), []);
});

test("writes new sites that it can read again", () => {
  const app = site({ names: "a.dev, b.dev", kind: "app", target: "3000", tls: "/etc/letsencrypt/live/a.dev/fullchain.pem", sockets: true, size: "50m" });
  const [plain, safe] = read(app);
  assert.equal(value(answer(plain)), "301 https://$host$request_uri");
  assert.equal(value(find(safe, "server_name")), "a.dev b.dev");
  assert.equal(value(find(safe, "ssl_certificate_key")), "/etc/letsencrypt/live/a.dev/privkey.pem");
  assert.equal(value(answer(locations(safe)[0])), "http://127.0.0.1:3000");
  assert.equal(value(answer(read(site({ names: "c.dev", kind: "folder", target: "/var/my site", tls: "", sockets: false, size: "" }))[0])), "/var/my site");
  assert.equal(value(answer(read(site({ names: "c.dev", kind: "redirect", target: "https://a.dev/", tls: "", sockets: false, size: "" }))[0])), "301 https://a.dev$request_uri");
});
