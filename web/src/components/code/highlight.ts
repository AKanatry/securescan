/** A tiny, dependency-free Python tokenizer for display purposes (not a parser). */

export type TokenClass = "kw" | "str" | "num" | "com" | "fn" | "bi" | "deco" | "";
export interface Token {
  text: string;
  cls: TokenClass;
}

const KEYWORDS = new Set(
  (
    "False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield match case"
  ).split(" "),
);
const BUILTINS = new Set(
  (
    "print len range str int float bool list dict set tuple open input eval exec compile isinstance super type object sorted enumerate zip map filter any all min max sum abs round getattr setattr hasattr repr bytes self cls"
  ).split(" "),
);

const NUMBER = /^(?:0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|\d[\d_]*\.?[\d_]*(?:[eE][+-]?\d+)?j?)/;
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*/;
const STRING_PREFIX = /^(?:[rRuUbBfF]{1,2})?(?:"""|'''|"|')/;

export function highlight(source: string): Token[][] {
  const lines = source.split("\n");
  const out: Token[][] = [];
  let triple: '"""' | "'''" | null = null;

  for (const line of lines) {
    const tokens: Token[] = [];
    let i = 0;
    const push = (text: string, cls: TokenClass) => {
      if (!text) return;
      const last = tokens[tokens.length - 1];
      if (last && last.cls === cls) last.text += text;
      else tokens.push({ text, cls });
    };

    if (triple) {
      const end = line.indexOf(triple);
      if (end < 0) {
        push(line, "str");
        out.push(tokens);
        continue;
      }
      push(line.slice(0, end + 3), "str");
      i = end + 3;
      triple = null;
    }

    let prevWord = "";
    while (i < line.length) {
      const rest = line.slice(i);
      const ch = rest[0]!;
      if (ch === "#") {
        push(rest, "com");
        break;
      }
      const sp = STRING_PREFIX.exec(rest);
      if (sp) {
        const quote = sp[0].replace(/^[A-Za-z]+/, "");
        const bodyStart = sp[0].length;
        if (quote.length === 3) {
          const end = rest.indexOf(quote, bodyStart);
          if (end < 0) {
            push(rest, "str");
            triple = quote as '"""' | "'''";
            break;
          }
          push(rest.slice(0, end + 3), "str");
          i += end + 3;
        } else {
          let j = bodyStart;
          while (j < rest.length && rest[j] !== quote) j += rest[j] === "\\" ? 2 : 1;
          push(rest.slice(0, j + 1), "str");
          i += j + 1;
        }
        prevWord = "";
        continue;
      }
      if (ch === "@" && tokens.every((t) => !t.text.trim())) {
        const m = /^@[\w.]+/.exec(rest);
        if (m) {
          push(m[0], "deco");
          i += m[0].length;
          continue;
        }
      }
      const num = /\d/.test(ch) ? NUMBER.exec(rest) : null;
      if (num) {
        push(num[0], "num");
        i += num[0].length;
        continue;
      }
      const id = IDENT.exec(rest);
      if (id) {
        const w = id[0];
        const after = rest[w.length];
        if (KEYWORDS.has(w)) push(w, "kw");
        else if (prevWord === "def" || prevWord === "class") push(w, "fn");
        else if (BUILTINS.has(w) && after !== ":") push(w, "bi");
        else if (after === "(") push(w, "fn");
        else push(w, "");
        prevWord = w;
        i += w.length;
        continue;
      }
      push(ch, "");
      if (ch !== " ") prevWord = "";
      i += 1;
    }
    out.push(tokens);
  }
  return out;
}
