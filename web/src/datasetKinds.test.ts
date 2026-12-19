import { expect, it } from "vitest";

// A view reads its network's dataset list for the kinds it shows. Without a kind filter the
// list carries every kind; only dataset management (the Datasets view) needs them all. The
// children of a follow, two per committed batch, are summarized by follow and read by page.
const views = import.meta.glob("./views/*.tsx", { query: "?raw", import: "default", eager: true }) as Record<string, string>;

/** The dataset list calls of each view, as written. */
function calls(): [string, string][] {
  const out: [string, string][] = [];
  for (const [file, source] of Object.entries(views)) {
    for (const m of source.matchAll(/get\(\s*"\/v1\/networks\/\{net\}\/datasets"/g)) {
      out.push([file, source.slice(m.index, source.indexOf(")", m.index + m[0].length))]);
    }
  }
  return out;
}

/** The views that read the dataset list without a kind filter, other than by page of one follow's children. */
function unfiltered(): string[] {
  return calls().filter(([, call]) => !/query\s*:\s*\{\s*kind\b/.test(call) && !/query\s*:\s*\{\s*follow\b/.test(call)).map(([file]) => file).sort();
}

it("asks the dataset list for the kinds each view shows", () => {
  expect(Object.keys(views).length).toBeGreaterThan(18);
  expect(unfiltered()).toEqual(["./views/Datasets.tsx"]);
});

// The list summarizes the children of follows (header and observation captures, two per batch)
// instead of listing them. A view that shows those kinds offers them by follow.
it("offers the children of follows in the views that show their kinds", () => {
  const showing = calls().filter(([, call]) => /kind\s*:\s*"[^"]*\b(range|observations)\b/.test(call)).map(([file]) => file);
  expect(showing.length).toBeGreaterThan(0);
  const byFollow = (file: string) => /\b(FollowList|DatasetChoices)\b/.test(views[file] ?? "");
  expect(showing.filter((file) => !byFollow(file)).sort()).toEqual([]);
  expect(byFollow("./views/Datasets.tsx")).toBe(true);
});
