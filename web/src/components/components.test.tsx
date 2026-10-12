import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SeverityBar } from "./charts/SeverityBar";
import { BarList } from "./charts/BarList";
import { TrendChart } from "./charts/TrendChart";
import { CodeViewer } from "./code/CodeViewer";
import { DiffView } from "./findings/DiffView";
import { TraceView } from "./findings/TraceView";
import { Modal, SeverityBadge, Tabs } from "./ui/primitives";
import type { Trace } from "@/api/types";

describe("SeverityBar", () => {
  it("lists every severity with its count so colour is never the only channel", () => {
    render(<SeverityBar counts={{ critical: 2, high: 0, medium: 5, low: 0, info: 1 }} />);
    expect(screen.getByRole("img", { name: /2 critical, 0 high, 5 medium, 0 low, 1 info/ })).toBeInTheDocument();
    const items = screen.getAllByRole("listitem");
    expect(items).toHaveLength(5);
    expect(within(items[0]!).getByText("Critical")).toBeInTheDocument();
    expect(within(items[0]!).getByText("2")).toBeInTheDocument();
  });
  it("renders an explicit empty state", () => {
    render(<SeverityBar counts={{ critical: 0, high: 0, medium: 0, low: 0, info: 0 }} />);
    expect(screen.getByRole("img", { name: /No findings/ })).toBeInTheDocument();
  });
  it("is interactive only when a handler is given", async () => {
    const onSelect = vi.fn();
    render(<SeverityBar counts={{ critical: 1, high: 1, medium: 0, low: 0, info: 0 }} onSelect={onSelect} />);
    await userEvent.click(screen.getByRole("button", { name: /High 1/ }));
    expect(onSelect).toHaveBeenCalledWith("high");
  });
});

describe("SeverityBadge", () => {
  it("always carries a text label and an icon", () => {
    const { container } = render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(container.querySelector("svg")).not.toBeNull();
  });
});

describe("BarList", () => {
  it("scales bars to the maximum and renders values as text", () => {
    const { container } = render(<BarList items={[{ key: "a", label: "A", value: 10 }, { key: "b", label: "B", value: 5 }]} />);
    const fills = container.querySelectorAll<HTMLElement>(".barlist-fill");
    expect(fills[0]!.style.width).toBe("100%");
    expect(fills[1]!.style.width).toBe("50%");
    expect(screen.getByText("10")).toBeInTheDocument();
  });
  it("treats labels as text, never HTML", () => {
    render(<BarList items={[{ key: "x", label: "<img src=x onerror=alert(1)>", value: 1 }]} />);
    expect(screen.getByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
  });
});

describe("TrendChart", () => {
  const pts = [
    { t: 1_700_000_000_000, total: 4, urgent: 1 },
    { t: 1_700_086_400_000, total: 9, urgent: 3 },
  ];
  it("exposes an accessible summary, a legend for two series and a table alternative", async () => {
    render(<TrendChart points={pts} />);
    expect(screen.getByRole("img", { name: /Latest: 9 total, 3 critical or high/ })).toBeInTheDocument();
    expect(screen.getByLabelText("Legend")).toHaveTextContent("All findings");
    expect(screen.getByLabelText("Legend")).toHaveTextContent("Critical + High");
    await userEvent.click(screen.getByRole("button", { name: /Table/ }));
    const rows = screen.getAllByRole("row");
    expect(rows).toHaveLength(3);
    expect(within(rows[1]!).getByText("9")).toBeInTheDocument(); // newest first
  });
  it("supports keyboard inspection of points", async () => {
    render(<TrendChart points={pts} />);
    const svg = screen.getByRole("img", { name: /Findings over time/ });
    svg.focus();
    await userEvent.keyboard("{ArrowLeft}");
    expect(await screen.findByRole("status")).toHaveTextContent("9");
    await userEvent.keyboard("{ArrowLeft}");
    expect(screen.getByRole("status")).toHaveTextContent("4");
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("status")).toBeNull();
  });
  it("handles a single data point without crashing", () => {
    render(<TrendChart points={[pts[0]!]} />);
    expect(screen.getByRole("img", { name: /Findings over time/ })).toBeInTheDocument();
  });
  it("shows an empty message without data", () => {
    render(<TrendChart points={[]} />);
    expect(screen.getByText(/Run a scan/)).toBeInTheDocument();
  });
});

describe("TraceView", () => {
  const loc = (line: number) => ({ file: "app/views.py", line, col: 0, end_line: line, end_col: 0 });
  const trace: Trace = {
    source_kind: "http",
    steps: [
      { kind: "source", location: loc(10), message: "Untrusted input: `request.args` (http)", code: "q = request.args['q']" },
      { kind: "call", location: loc(11), message: "Passed to `run()`", code: "run(q)" },
      { kind: "sink", location: loc(20), message: "Reaches `os.system` (command-injection)", code: "os.system(c)" },
    ],
  };
  it("renders every hop in order and reports selections", async () => {
    const onSelect = vi.fn();
    render(<TraceView trace={trace} selected={2} onSelect={onSelect} />);
    const steps = screen.getAllByRole("listitem");
    expect(steps).toHaveLength(3);
    expect(steps[0]).toHaveTextContent("Source");
    expect(steps[2]).toHaveTextContent("Sink");
    expect(within(steps[2]!).getByRole("button")).toHaveAttribute("aria-current", "step");
    await userEvent.click(within(steps[1]!).getByRole("button"));
    expect(onSelect).toHaveBeenCalledWith(1, trace.steps[1]);
  });
});

describe("DiffView", () => {
  it("highlights only the changed lines", () => {
    render(<DiffView before={["a = 1", "h = hashlib.md5(x)", "b = 2"]} after={["a = 1", "h = hashlib.sha256(x)", "b = 2"]} startLine={10} />);
    expect(screen.getByLabelText("removed").parentElement).toHaveTextContent("hashlib.md5");
    expect(screen.getByLabelText("added").parentElement).toHaveTextContent("hashlib.sha256");
    expect(screen.getAllByLabelText(/removed|added/)).toHaveLength(2);
  });
});

describe("CodeViewer", () => {
  const src = Array.from({ length: 20 }, (_, i) => `x${i} = ${i}`).join("\n");
  it("numbers lines from startLine and marks annotated ones", () => {
    const { container } = render(<CodeViewer source={src} startLine={5} marks={[{ line: 7, severity: "high", step: 1, kind: "source" }]} />);
    expect(container.querySelector('[data-line="5"]')).not.toBeNull();
    expect(container.querySelector('[data-line="7"]')).toHaveClass("code-row--high");
    expect(container.querySelector('[data-line="7"] .pin')).toHaveTextContent("1");
  });
  it("windows very large files around the focus line and can expand", async () => {
    const big = Array.from({ length: 3000 }, (_, i) => `v${i} = ${i}`).join("\n");
    const { container } = render(<CodeViewer source={big} focusLine={1500} />);
    expect(container.querySelectorAll("tr").length).toBeLessThan(400);
    await userEvent.click(screen.getAllByRole("button", { name: /show the whole file/ })[0]!);
    expect(container.querySelectorAll("tr").length).toBe(3000);
  });
  it("renders source as text, not markup", () => {
    const { container } = render(<CodeViewer source={'x = "<script>alert(1)</script>"'} />);
    expect(container.querySelector("script")).toBeNull();
    expect(container.textContent).toContain("<script>alert(1)</script>");
  });
});

describe("Modal", () => {
  it("is labelled, closes on Escape and traps focus", async () => {
    const onClose = vi.fn();
    render(
      <Modal title="Confirm" onClose={onClose}>
        <button>first</button>
        <button>last</button>
      </Modal>,
    );
    const dialog = screen.getByRole("dialog", { name: "Confirm" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    screen.getByRole("button", { name: "last" }).focus();
    await userEvent.tab();
    expect(document.activeElement).toBe(within(dialog).getByRole("button", { name: "Close dialog" }));
    await userEvent.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalled();
  });
});

describe("Tabs", () => {
  it("exposes selection state and supports arrow-key navigation", async () => {
    const onChange = vi.fn();
    render(<Tabs label="t" value="a" onChange={onChange} tabs={[{ id: "a", label: "A" }, { id: "b", label: "B", count: 3 }]} />);
    expect(screen.getByRole("tab", { name: "A" })).toHaveAttribute("aria-selected", "true");
    screen.getByRole("tab", { name: "A" }).focus();
    await userEvent.keyboard("{ArrowRight}");
    expect(onChange).toHaveBeenCalledWith("b");
  });
});
