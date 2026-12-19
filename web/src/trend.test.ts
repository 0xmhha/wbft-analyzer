import { describe, expect, it } from "vitest";
import { margin, plot, reportWindow } from "./trend";

const point = (at: string, rate: number) => ({ report: at, at, kind: "late_seal", node: "", rate });

describe("plot", () => {
  it("orders points by time, spans the box, and draws absolute thresholds only", () => {
    const p = plot(
      [point("2026-10-12T00:02:00Z", 0.02), point("2026-10-12T00:00:00Z", 0), point("2026-10-12T00:01:00Z", 0.04)],
      [
        { id: 1, kind: "late_seal", node: "", window: 3, baseline: 0, mode: "absolute", threshold: 0.03, webhook: "" },
        { id: 2, kind: "late_seal", node: "", window: 1, baseline: 3, mode: "relative", threshold: 2, webhook: "" },
      ],
      640,
      240,
    );
    expect(p.dots.map((d) => d.rate)).toEqual([0, 0.04, 0.02]);
    expect(p.dots[0]?.x).toBe(margin.left);
    expect(p.dots[2]?.x).toBe(640 - margin.right);
    expect(p.dots[0]?.y).toBe(240 - margin.bottom); // rate 0 on the axis
    expect(p.thresholds).toHaveLength(1);
    expect(p.thresholds[0]?.label).toBe("rule 1: rate > 0.03");
    expect(p.path.startsWith("M")).toBe(true);
  });

  it("draws nothing without points", () => {
    const p = plot([], [], 640, 240);
    expect(p.dots).toEqual([]);
    expect(p.path).toBe("");
  });
});

describe("reportWindow", () => {
  it("spans the reports in time, not in the order of the time text", () => {
    // In one second, "00.5Z" sorts before "00Z" as text, and an offset other than Z by its local time.
    expect(reportWindow(["2026-10-12T00:00:00.5Z", "2026-10-12T00:00:00Z", "2026-10-12T08:59:59+09:00"])).toEqual({
      from: "2026-10-12T08:59:59+09:00",
      to: "2026-10-12T00:00:00.5Z",
    });
  });

  it("leaves out times that do not parse, and is empty without reports", () => {
    expect(reportWindow(["yesterday", "2026-10-12T00:00:00Z"])).toEqual({ from: "2026-10-12T00:00:00Z", to: "2026-10-12T00:00:00Z" });
    expect(reportWindow([])).toEqual({ from: undefined, to: undefined });
  });
});
