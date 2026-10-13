/** A tiny, dependency-free Python / JavaScript tokenizer for display purposes (not a parser). */

export type Language = "python" | "javascript";

/** The language to highlight a file as, from its name. */
export function languageOf(path?: string): Language {
  return path && /\.[cm]?[jt]sx?$/i.test(path) ? "javascript" : "python";
}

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

const JS_KEYWORDS = new Set(
  (
    "async await break case catch class const continue debugger default delete do else export extends finally for from function if import in instanceof let new of return static super switch this throw try typeof var void while with yield null undefined true false interface type enum implements namespace readonly private public protected abstract declare as"
  ).split(" "),
);
const JS_BUILTINS = new Set(
  (
    "console require module exports process window document JSON Math Promise Array Object String Number Boolean Date RegExp Map Set Error fetch setTimeout setInterval eval Buffer"
  ).split(" "),
);
const JS_IDENT = /^[A-Za-z_$][A-Za-z0-9_$]*/;
const JS_STRING = /^["']/;

const NUMBER = /^(?:0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|\d[\d_]*\.?[\d_]*(?:[eE][+-]?\d+)?j?)/;
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*/;
const STRING_PREFIX = /^(?:[rRuUbBfF]{1,2})?(?:"""|'''|"|')/;

export function highlight(source: string, language: Language = "python"): Token[][] {
  const lines = source.split("\n");
  const out: Token[][] = [];
  const js = language === "javascript";
  const keywords = js ? JS_KEYWORDS : KEYWORDS;
  const builtins = js ? JS_BUILTINS : BUILTINS;
  const identifier = js ? JS_IDENT : IDENT;
  // text that continues on the next line: a triple-quoted string (Python), a template literal or a block comment (JS)
  let triple: '"""' | "'''" | "`" | "*/" | null = null;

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
      const cls: TokenClass = triple === "*/" ? "com" : "str";
      let end = line.indexOf(triple);
      while (triple === "`" && end > 0 && line[end - 1] === "\\") end = line.indexOf(triple, end + 1);
      if (end < 0) {
        push(line, cls);
        out.push(tokens);
        continue;
      }
      push(line.slice(0, end + triple.length), cls);
      i = end + triple.length;
      triple = null;
    }

    let prevWord = "";
    while (i < line.length) {
      const rest = line.slice(i);
      const ch = rest[0]!;
      if (js ? rest.startsWith("//") : ch === "#") {
        push(rest, "com");
        break;
      }
      if (js && rest.startsWith("/*")) {
        const end = rest.indexOf("*/", 2);
        if (end < 0) {
          push(rest, "com");
          triple = "*/";
          break;
        }
        push(rest.slice(0, end + 2), "com");
        i += end + 2;
        continue;
      }
      if (js && ch === "`") {
        let j = 1;
        while (j < rest.length && rest[j] !== "`") j += rest[j] === "\\" ? 2 : 1;
        if (j >= rest.length) {
          push(rest, "str");
          triple = "`";
          break;
        }
        push(rest.slice(0, j + 1), "str");
        i += j + 1;
        prevWord = "";
        continue;
      }
      const sp = (js ? JS_STRING : STRING_PREFIX).exec(rest);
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
      const id = identifier.exec(rest);
      if (id) {
        const w = id[0];
        const after = rest[w.length];
        if (keywords.has(w)) push(w, "kw");
        else if (prevWord === "def" || prevWord === "class" || (js && prevWord === "function")) push(w, "fn");
        else if (builtins.has(w) && after !== ":") push(w, "bi");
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
