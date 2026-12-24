// src/test/field-scan-precision-2026-12.test.js
//
// Pins from the 2026-12-24 field scan of a Cloudflare Workers + D1 office app
// (one Worker, a single-file router behind one session gate, D1 statements
// with numbered placeholders). Every negative below is a finding the scanner
// reported on working code, reproduced through the real PROBES registry
// before its fix. Every positive pins recall the fix must not cost: for each
// shape that went quiet there is a neighbour that looks like it and is not
// provable, and it still fires.

import { describe, it, expect } from 'vitest';
import { PROBES } from '../lib/probes.js';
import { collectSqlConstants, everyHoleIsConstantSql } from '../lib/probes/_internal/sql-const.js';

const PROBE_BY_NAME = Object.fromEntries(PROBES.map((p) => [p.name, p.fn]));
const file = (path, content) => ({ path, content });
const run = (name, ...files) => PROBE_BY_NAME[name](files);
const titles = (res) => res.map((x) => `${x.severity}:${x.title}`).join(' | ');
const none = (res, re) =>
  expect(
    res.filter((x) => re.test(x.title)),
    titles(res)
  ).toHaveLength(0);
const some = (res, re) =>
  expect(
    res.some((x) => re.test(x.title)),
    titles(res)
  ).toBe(true);

const SQLI = /SQL query built with template-literal interpolation/;
const sql = (body) => run('SQL Injection', file('src/store.ts', body));

describe('SQL Injection: a hole filled from a same-file constant is the author\u2019s own text', () => {
  it('a guard clause kept in a const string', () => {
    none(
      sql(`export async function send(env, d) {
  const unsent = "EXISTS (SELECT 1 FROM drafts WHERE id = ?1 AND COALESCE(send_state, '') != 'sent')";
  await env.DB.prepare(
    \`UPDATE asks SET status = 'waiting', version = version + 1 WHERE id = ?2 AND \${unsent}\`,
  ).bind(d.id, d.askId).run();
}
`),
      SQLI
    );
  });

  it('a const declared on one line and its literal on the next (the formatter\u2019s wrap)', () => {
    none(
      sql(`export async function finish(env) {
  const clear =
    "link_token_enc = NULL, link_mode = NULL, link_expires = NULL, updated_at = ?1";
  await env.DB.prepare(\`UPDATE bank_connection SET \${clear}, status = 'connected' WHERE id = 1\`)
    .bind(Date.now())
    .run();
}
`),
      SQLI
    );
  });

  it('a template-returning const called with a number literal (a numbered placeholder)', () => {
    none(
      sql(`const HOLDS = (n: number) => \`EXISTS (SELECT 1 FROM bank_connection WHERE id = 1 AND sync_lock = ?\${n})\`;
export const drop = (env, gone, held) =>
  env.DB.prepare(
    \`DELETE FROM bank_transactions WHERE id IN (SELECT value FROM json_each(?1)) AND \${HOLDS(2)}\`,
  ).bind(JSON.stringify(gone), held);
`),
      SQLI
    );
  });

  it('a literal picked by a ternary, and a numeric const plus one', () => {
    none(
      sql(`const PAGE = 100;
export const read = (env, after, paging) =>
  env.DB.prepare(
    \`SELECT seq, body_enc FROM posts WHERE seq > ?1
     ORDER BY seq \${paging ? "ASC" : "DESC"} LIMIT \${PAGE + 1}\`,
  ).bind(after).all();
`),
      SQLI
    );
  });
});

describe('SQL Injection: what cannot be proven from the file still fires', () => {
  it('a request value in the hole', () => {
    some(
      sql(`export const find = (env, req) =>
  env.DB.prepare(\`SELECT * FROM users WHERE name = '\${req.query.name}'\`).all();
`),
      SQLI
    );
  });

  it('a table name that arrives as a parameter', () => {
    some(
      sql(`export const exists = (env, table, id) =>
  env.DB.prepare(\`SELECT 1 FROM \${table} WHERE id = ?1\`).bind(id).first();
`),
      SQLI
    );
  });

  it('a column list built at run time', () => {
    some(
      sql(`export const patch = (env, sets, id) =>
  env.DB.prepare(\`UPDATE asks SET \${Object.keys(sets).join(", ")} WHERE id = ?1\`).bind(id).run();
`),
      SQLI
    );
  });

  it('a const bound to something other than a literal', () => {
    some(
      sql(`export const find = (env, req) => {
  const where = "name = '" + req.query.name + "'";
  return env.DB.prepare(\`SELECT * FROM users WHERE \${where}\`).all();
};
`),
      SQLI
    );
  });

  it('a name that is a constant in one place and a parameter in another', () => {
    some(
      sql(`const order = "created_at DESC";
export const list = (env) => env.DB.prepare(\`SELECT * FROM t ORDER BY \${order}\`).all();
export const sorted = (env, order) => env.DB.prepare(\`SELECT * FROM t ORDER BY \${order}\`).all();
`),
      SQLI
    );
  });

  it('a name declared twice, or with let', () => {
    some(
      sql(`let order = "created_at DESC";
export const list = (env, req) => {
  if (req.query.sort) order = req.query.sort;
  return env.DB.prepare(\`SELECT * FROM t ORDER BY \${order}\`).all();
};
`),
      SQLI
    );
  });

  it('the template-returning const called with a value instead of a number literal', () => {
    some(
      sql(`const HOLDS = (n) => \`EXISTS (SELECT 1 FROM lock WHERE held = ?\${n})\`;
export const drop = (env, req) =>
  env.DB.prepare(\`DELETE FROM rows WHERE \${HOLDS(req.query.n)}\`).run();
`),
      SQLI
    );
  });

  it('a template-returning const whose body reads something other than its parameters', () => {
    some(
      sql(`let tenant = "a";
const SCOPED = (n) => \`tenant = '\${tenant}' AND id = ?\${n}\`;
export const one = (env, id) => env.DB.prepare(\`SELECT * FROM rows WHERE \${SCOPED(1)}\`).bind(id).first();
`),
      SQLI
    );
  });

  it('a ternary with a branch that is not a literal', () => {
    some(
      sql(`export const list = (env, req, paging) =>
  env.DB.prepare(\`SELECT * FROM t ORDER BY seq \${paging ? req.query.dir : "DESC"}\`).all();
`),
      SQLI
    );
  });

  it('an HTML escaper is not a SQL sanitizer, and a comparison does not make a number', () => {
    some(
      sql(`const escapeHtml = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;");
export const find = (env, name, limit) => {
  if (limit > 100) return [];
  return env.DB.prepare(\`SELECT * FROM users WHERE name = '\${escapeHtml(name)}' LIMIT \${limit}\`).all();
};
`),
      SQLI
    );
  });
});

describe('the constant collector declines what it cannot bound', () => {
  it('a template inside a hole reads as unknown', () => {
    const k = collectSqlConstants('const a = "x";');
    expect(everyHoleIsConstantSql('SELECT ${a} ${`${b}`}', k)).toBe(false);
  });
  it('a template with no hole is not this helper\u2019s call', () => {
    expect(everyHoleIsConstantSql('SELECT 1', collectSqlConstants(''))).toBe(false);
  });
  it('a destructured or caught name of the same spelling is not trusted', () => {
    const k = collectSqlConstants('const where = "a = 1";\nconst { where: w, where } = req.body;');
    expect(k.strings.has('where')).toBe(false);
  });
});

const WORKER = (gate) => `import { readSession } from "./auth.ts";
async function api(request, env, url) {
  const method = request.method;
  const path = url.pathname;
  if (path === "/api/login" && method === "POST") return login(env, request);
  const session = await readSession(env, request);
${gate}
  if (path.startsWith("/api/docs/") && method === "DELETE") {
    await env.DB.prepare("DELETE FROM documents WHERE id = ?1").bind(path.slice(10)).run();
    return new Response(null, { status: 204 });
  }
  return new Response("Not found", { status: 404 });
}
export default {
  async fetch(request, env) {
    return api(request, env, new URL(request.url));
  },
};
`;
const NOAUTH = /Destructive HTTP handler/;

describe('API Route Auth: one session gate in front of a single-file router', () => {
  it('a missing session answered with 401 is the auth check', () => {
    none(
      run(
        'API Route Auth',
        file('src/worker.ts', WORKER('  if (!session) throw new HttpError(401, "Sign in.");'))
      ),
      NOAUTH
    );
  });

  it('the same gate as a returned response', () => {
    none(
      run(
        'API Route Auth',
        file(
          'src/worker.ts',
          WORKER('  if (!session) return new Response("Unauthorized", { status: 401 });')
        )
      ),
      NOAUTH
    );
  });

  it('a router with no gate still fires', () => {
    some(run('API Route Auth', file('src/worker.ts', WORKER(''))), NOAUTH);
  });

  it('refusing a missing body is not an auth check', () => {
    some(
      run(
        'API Route Auth',
        file(
          'src/worker.ts',
          WORKER('  if (!request.body) return new Response("Bad request", { status: 400 });')
        )
      ),
      NOAUTH
    );
  });

  it('a session that is read and then answered with something other than a refusal', () => {
    some(
      run(
        'API Route Auth',
        file('src/worker.ts', WORKER('  if (!session) console.log("anonymous caller");'))
      ),
      NOAUTH
    );
  });
});
