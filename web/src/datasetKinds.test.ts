import { expect, it } from "vitest";

// A view reads its network's dataset list for the kinds it shows. Without a kind filter the
// list carries every dataset, and a long follow adds two per committed batch; only dataset
// management (the Datasets view) needs them all.
const views = import.meta.glob("./views/*.tsx", { query: "?raw", import: "default", eager: true }) as Record<string, string>;

/** The views that read the dataset list without a kind filter. */
function unfiltered(): string[] {
  const out: string[] = [];
  for (const [file, source] of Object.entries(views)) {
    for (const m of source.matchAll(/get\(\s*"\/v1\/networks\/\{net\}\/datasets"/g)) {
      const call = source.slice(m.index, source.indexOf(")", m.index + m[0].length));
      if (!/query\s*:\s*\{\s*kind\s*:/.test(call)) out.push(file);
    }
  }
  return out.sort();
}

it("asks the dataset list for the kinds each view shows", () => {
  expect(Object.keys(views).length).toBeGreaterThan(18);
  expect(unfiltered()).toEqual(["./views/Datasets.tsx"]);
});
