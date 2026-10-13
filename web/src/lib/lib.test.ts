import { describe, expect, it } from "vitest";
import { aggregateTrend } from "./trend";
import { basename, compact, dirname, duration, plural, relativeTime, titleCase } from "./format";
import { emptyCounts, gradeClass, totalOf, worstSeverity } from "./severity";
import { axisLabel, niceTicks } from "@/components/charts/utils";
import { highlight, languageOf } from "@/components/code/highlight";

describe("format", () => {
  it("formats relative time", () => {
    const now = new Date("2026-01-10T12:00:00Z").getTime();
    expect(relativeTime("2026-01-10T11:59:50Z", now)).toBe("just now");
    expect(relativeTime("2026-01-10T11:00:00Z", now)).toBe("1 hour ago");
    expect(relativeTime("2026-01-08T12:00:00Z", now)).toBe("2 days ago");
    expect(relativeTime(null)).toBe("-");
  });
  it("formats durations, counts and paths", () => {
    expect(duration(81)).toBe("81 ms");
    expect(duration(2500)).toBe("2.50 s");
    expect(duration(125_000)).toBe("2m 5s");
    expect(compact(950)).toBe("950");
    expect(compact(12_400)).toBe("12K");
    expect(compact(1_500_000)).toBe("1.5M");
    expect(plural(1, "scan")).toBe("1 scan");
    expect(plural(2, "scan")).toBe("2 scans");
    expect(basename("a/b/c.py")).toBe("c.py");
    expect(dirname("a/b/c.py")).toBe("a/b/");
    expect(dirname("c.py")).toBe("");
    expect(titleCase("false_positive")).toBe("False Positive");
  });
});

describe("severity helpers", () => {
  it("counts and ranks", () => {
    const c = { ...emptyCounts(), high: 2, low: 1 };
    expect(totalOf(c)).toBe(3);
    expect(worstSeverity(c)).toBe("high");
    expect(worstSeverity(emptyCounts())).toBeNull();
    expect(gradeClass("B")).toBe("grade--B");
    expect(gradeClass(null)).toBe("grade--none");
    expect(gradeClass("-")).toBe("grade--none");
  });
});

describe("trend aggregation", () => {
  const point = (project: string, at: string, total: number, crit = 0, high = 0) => ({
    scan_id: `${project}-${at}`,
    project_id: project,
    project,
    created_at: at,
    counts: { ...emptyCounts(), critical: crit, high },
    total,
    risk_score: 0,
  });
  it("carries each project's latest state forward", () => {
    const out = aggregateTrend([
      point("a", "2026-01-02T00:00:00Z", 5, 1, 1),
      point("b", "2026-01-03T00:00:00Z", 10, 0, 2),
      point("a", "2026-01-04T00:00:00Z", 2, 0, 0),
    ]);
    expect(out.map((p) => p.total)).toEqual([5, 15, 12]);
    expect(out.map((p) => p.urgent)).toEqual([2, 4, 2]);
  });
  it("sorts unordered input", () => {
    const out = aggregateTrend([point("a", "2026-01-04T00:00:00Z", 9), point("a", "2026-01-01T00:00:00Z", 3)]);
    expect(out.map((p) => p.total)).toEqual([3, 9]);
  });
  it("handles no data", () => expect(aggregateTrend([])).toEqual([]));
});

describe("chart axis math", () => {
  it("produces clean ticks starting at zero", () => {
    expect(niceTicks(0)).toEqual([0, 1]);
    const t = niceTicks(87, 4);
    expect(t[0]).toBe(0);
    expect(t[t.length - 1]).toBeGreaterThanOrEqual(87);
    expect(t.every((v) => Number.isInteger(v))).toBe(true);
    expect(niceTicks(1234, 4)).toContain(1000);
  });
  it("abbreviates large values", () => {
    expect(axisLabel(500)).toBe("500");
    expect(axisLabel(2000)).toBe("2K");
    expect(axisLabel(3_000_000)).toBe("3M");
  });
});

describe("javascript tokenizer", () => {
  const kinds = (src: string) => highlight(src, "javascript")[0]!.filter((t) => t.cls).map((t) => `${t.cls}:${t.text.trim()}`);
  it("tokenises keywords, strings, numbers and // comments", () => {
    expect(kinds("const x = require('fs'); // note")).toEqual(["kw:const", "bi:require", "str:'fs'", "com:// note"]);
    expect(kinds("function run(a) { return 42 }")).toEqual(["kw:function", "fn:run", "kw:return", "num:42"]);
  });
  it("treats # as an ordinary character", () => {
    expect(highlight("a#b", "javascript")[0]!.some((t) => t.cls === "com")).toBe(false);
  });
  it("tracks template literals and block comments across lines", () => {
    const lines = highlight("const s = `a\n${b}\nc` + 1;\n/* x\ny */ z();", "javascript");
    expect(lines[1]![0]!.cls).toBe("str");
    expect(lines[2]!.map((t) => t.cls)).toContain("num");
    expect(lines[3]![0]!.cls).toBe("com");
    expect(lines[4]!.map((t) => t.cls)).toContain("com");
  });
  it("is lossless and picks the language from the file name", () => {
    const src = "export default async (req, res) => { res.send(`<p>${req.query.n}</p>`); };\n// done";
    expect(highlight(src, "javascript").map((l) => l.map((t) => t.text).join("")).join("\n")).toBe(src);
    expect(languageOf("src/app.ts")).toBe("javascript");
    expect(languageOf("a/b.mjs")).toBe("javascript");
    expect(languageOf("a/b.py")).toBe("python");
    expect(languageOf(undefined)).toBe("python");
  });
});

describe("python tokenizer", () => {
  const kinds = (src: string) => highlight(src)[0]!.filter((t) => t.cls).map((t) => `${t.cls}:${t.text.trim()}`);
  it("tokenises keywords, strings, numbers, comments, decorators and function names", () => {
    expect(kinds('def run(x): return "a" + 42  # note')).toEqual(["kw:def", "fn:run", "kw:return", 'str:"a"', "num:42", "com:# note"]);
    expect(kinds("@app.route('/x')")).toEqual(["deco:@app.route", "str:'/x'"]);
    expect(kinds("os.system(cmd)")[0]).toBe("fn:system");
  });
  it("tracks triple-quoted strings across lines", () => {
    const lines = highlight('x = """a\nb\nc""" + 1\ny = 2');
    expect(lines).toHaveLength(4);
    expect(lines[1]![0]!.cls).toBe("str");
    expect(lines[2]!.map((t) => t.cls)).toContain("num");
    expect(lines[3]!.some((t) => t.cls === "str")).toBe(false);
  });
  it("does not treat # inside strings as a comment, and handles escapes", () => {
    const toks = highlight('s = "a # b \\" c"  # real')[0]!;
    expect(toks.filter((t) => t.cls === "com")).toHaveLength(1);
    expect(toks.find((t) => t.cls === "str")!.text).toBe('"a # b \\" c"');
  });
  it("is lossless: concatenated tokens equal the input", () => {
    const src = 'import os\n\nclass A(B):\n    def f(self, x=1.5e3):\n        return f"{x!r}" or \'q\'\n';
    const out = highlight(src).map((l) => l.map((t) => t.text).join("")).join("\n");
    expect(out).toBe(src);
  });
  it("copes with unterminated strings and odd input", () => {
    expect(() => highlight('x = "unterminated\n"""\n\x00 weird')).not.toThrow();
  });
});
