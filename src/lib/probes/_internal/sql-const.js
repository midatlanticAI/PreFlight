// src/lib/probes/_internal/sql-const.js
//
// Same-file proof that a `${...}` inside a SQL template is text the author
// wrote, for the SQL Injection probe.
//
// Field scan 2026-12-24 (a Cloudflare Workers + D1 office app): 20 criticals,
// none of them an injection. Fourteen had this shape:
//
//   const HOLDS = (n) => `EXISTS (SELECT 1 FROM lock WHERE id = 1 AND held = ?${n})`;
//   db.prepare(`DELETE FROM rows WHERE stale = 1 AND ${HOLDS(2)}`).bind(a, held)
//
//   const unsent = "EXISTS (SELECT 1 FROM drafts WHERE id = ?1 AND state != 'sent')";
//   db.prepare(`UPDATE asks SET status = 'waiting' WHERE id = ?2 AND ${unsent}`)
//
//   db.prepare(`... ORDER BY seq ${paging ? "ASC" : "DESC"} LIMIT ${PAGE + 1}`)
//
// A fragment of SQL kept in a constant and reused is how a guard clause gets
// written once instead of six times. Nothing a request sends can reach it.
//
// This is NOT the constant resolver the HTML sinks use (const-eval.js). That
// one trusts a local escaper and treats `x > 1` as proof x is a number, which
// is right for markup and wrong for SQL: an HTML escaper does not make a value
// safe in a query, and a string compared to a number is still a string. Here a
// value counts only when its declaration is in view and is a literal:
//
//   - a string, template-without-holes or number literal;
//   - a name bound once, by `const`, to such a literal, and never also a
//     parameter, a second declaration or a destructured name in the file;
//   - a numeric constant plus or minus a number literal;
//   - a ternary whose two branches are string or number literals;
//   - a call, with number-literal arguments only, of a `const` arrow whose
//     body is one template with no holes except its own parameters.
//
// Anything else declines, and the probe fires as before. A column list built
// from Object.keys, a table name passed as a parameter, a fragment handed in
// by a caller: none of those is provable from one file, and all still fire.

const STRING_LIT = String.raw`'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|\`[^\`$]*\``;
const NUMBER_LIT = String.raw`-?\d[\d_]*(?:\.\d+)?`;
const NAME = String.raw`[A-Za-z_$][\w$]*`;
// An optional TypeScript annotation between the name and the `=`.
const ANNOTATION = String.raw`(?:\s*:\s*[\w<>[\]., |]+?)?`;

const CONST_STRING_RE = new RegExp(
  String.raw`\bconst\s+(${NAME})${ANNOTATION}\s*=\s*(?:${STRING_LIT})\s*(?:;|$)`,
  'gm'
);
const CONST_NUMBER_RE = new RegExp(
  String.raw`\bconst\s+(${NAME})${ANNOTATION}\s*=\s*(?:${NUMBER_LIT})\s*(?:;|$)`,
  'gm'
);
// const HOLDS = (n: number) => `...?${n}...`;
const CONST_TEMPLATE_FN_RE = new RegExp(
  String.raw`\bconst\s+(${NAME})\s*=\s*\(([^()]*)\)${ANNOTATION}\s*=>\s*\`([^\`]*)\`\s*(?:;|$)`,
  'gm'
);

const IS_STRING = new RegExp(`^(?:${STRING_LIT})$`);
const IS_NUMBER = new RegExp(`^(?:${NUMBER_LIT})$`);
const IS_NAME = new RegExp(`^${NAME}$`);

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// True when `name` has exactly one binding in the file: the `const` that was
// matched. A second declaration, a parameter or a destructured name of the
// same spelling could hold anything, and one file cannot say which is in
// scope at the query, so the name is not trusted at all.
function boundOnce(content, name) {
  const n = escapeRe(name);
  const declared = content.match(new RegExp(String.raw`\b(?:const|let|var)\s+${n}\b`, 'g')) || [];
  if (declared.length !== 1) return false;
  // function f(a, name) / function (name = 1)
  if (new RegExp(String.raw`\bfunction\b[^(]*\([^)]*\b${n}\b[^)]*\)`).test(content)) return false;
  // (a, name) => / (name: string) => / name =>
  if (new RegExp(String.raw`\([^()]*\b${n}\b[^()]*\)\s*(?::\s*[^=;{]+)?=>`).test(content))
    return false;
  if (new RegExp(String.raw`(?<![\w$.])${n}\s*=>`).test(content)) return false;
  // const { name } = ... / const [name] = ... / for (const [k, name] of ...)
  if (
    new RegExp(String.raw`[{[][^{}[\]=]*\b${n}\b[^{}[\]=]*[}\]]\s*(?:=[^=>]|of\b|in\b)`).test(
      content
    )
  )
    return false;
  // catch (name)
  if (new RegExp(String.raw`\bcatch\s*\(\s*${n}\s*\)`).test(content)) return false;
  return true;
}

/** The substitutions of a template body, or null when one cannot be bounded. */
export function templateHoles(body) {
  const holes = [];
  let i = 0;
  while (i < body.length) {
    const c = body[i];
    if (c === '\\') {
      i += 2;
      continue;
    }
    if (c === '$' && body[i + 1] === '{') {
      let depth = 1;
      let j = i + 2;
      for (; j < body.length && depth > 0; j++) {
        const d = body[j];
        // A template inside the hole: more than this reads.
        if (d === '`') return null;
        if (d === '{') depth++;
        else if (d === '}') depth--;
      }
      if (depth !== 0) return null;
      holes.push(body.slice(i + 2, j - 1).trim());
      i = j;
      continue;
    }
    i++;
  }
  return holes;
}

/**
 * The names in `content` (comments already blanked) that are provably
 * author-written SQL text or plain numbers.
 */
export function collectSqlConstants(content) {
  const strings = new Set();
  const numbers = new Set();
  const templateFns = new Map();
  if (typeof content !== 'string' || !content) return { strings, numbers, templateFns };

  for (const m of content.matchAll(CONST_NUMBER_RE))
    if (boundOnce(content, m[1])) numbers.add(m[1]);
  for (const m of content.matchAll(CONST_STRING_RE))
    if (!numbers.has(m[1]) && boundOnce(content, m[1])) strings.add(m[1]);
  for (const m of content.matchAll(CONST_TEMPLATE_FN_RE)) {
    const [, name, rawParams, body] = m;
    // The function's own parameters are bindings of its own names, so the
    // once-only rule is asked of the function name alone.
    const declared =
      content.match(
        new RegExp(String.raw`\b(?:const|let|var|function)\s+${escapeRe(name)}\b`, 'g')
      ) || [];
    if (declared.length !== 1) continue;
    const params = rawParams
      .split(',')
      .map((p) => p.trim().replace(/\s*[:=].*$/s, ''))
      .filter(Boolean);
    if (!params.every((p) => IS_NAME.test(p))) continue;
    const holes = templateHoles(body);
    if (!holes || !holes.every((h) => params.includes(h))) continue;
    templateFns.set(name, params.length);
  }
  return { strings, numbers, templateFns };
}

function isConstantHole(expr, k) {
  const e = expr.trim();
  if (!e) return false;
  if (IS_NUMBER.test(e) || IS_STRING.test(e)) return true;
  if (IS_NAME.test(e)) return k.strings.has(e) || k.numbers.has(e);

  // PAGE + 1, PAGE - 1, 1 + PAGE: a numeric constant and a number literal.
  const sum = e.match(new RegExp(`^(${NAME}|${NUMBER_LIT})\\s*[+-]\\s*(${NAME}|${NUMBER_LIT})$`));
  if (sum) {
    const ok = (t) => IS_NUMBER.test(t) || k.numbers.has(t);
    return ok(sum[1]) && ok(sum[2]);
  }

  // cond ? "ASC" : "DESC". The condition may be anything: whichever way it
  // goes, the text that lands in the query is one of two literals.
  const pick = e.match(
    new RegExp(`^[^?]+\\?\\s*(${STRING_LIT}|${NUMBER_LIT})\\s*:\\s*(${STRING_LIT}|${NUMBER_LIT})$`)
  );
  if (pick) return true;

  // HOLDS(2): a template-returning constant called with number literals.
  const call = e.match(new RegExp(`^(${NAME})\\s*\\(([^()]*)\\)$`));
  if (call && k.templateFns.has(call[1])) {
    const args = call[2].trim() ? call[2].split(',').map((a) => a.trim()) : [];
    return args.length <= k.templateFns.get(call[1]) && args.every((a) => IS_NUMBER.test(a));
  }
  return false;
}

/**
 * True when the template has at least one substitution and every one of them
 * is provably author-written. False (the probe fires) for anything unproven.
 */
export function everyHoleIsConstantSql(body, k) {
  const holes = templateHoles(body);
  if (!holes || holes.length === 0) return false;
  return holes.every((h) => isConstantHole(h, k));
}
