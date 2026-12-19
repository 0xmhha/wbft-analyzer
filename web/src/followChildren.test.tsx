import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Schemas } from "./api/client";
import { followSummaryText } from "./followChildren";
import { FollowList, FollowPage } from "./views/FollowChildren";

const follow: Schemas["StoreFollowSummary"] = {
  dataset_id: 4, name: "follow-a", status: "importing", children: 208000,
  kinds: [{ kind: "observations", count: 104000 }, { kind: "range", count: 104000 }],
  from_index: "1", to_index: "10400000",
};

describe("follow child datasets", () => {
  it("summarizes a follow's children by kind and index range", () => {
    expect(followSummaryText(follow)).toBe("follow-a · 208,000 child datasets (104,000 observations, 104,000 range) · indices 1–10400000");
    expect(followSummaryText({ ...follow, children: 0, kinds: [], from_index: null, to_index: null })).toBe("follow-a · no child datasets of these kinds");
  });
  it("lists each follow once, with its children behind a page", () => {
    const html = renderToStaticMarkup(<FollowList net={1} follows={[follow, { ...follow, dataset_id: 5, name: "follow-b" }]} onAuth={() => {}} />);
    expect(html).toContain("follow-a");
    expect(html).toContain("follow-b");
    expect(html).toContain("208,000 child datasets (104,000 observations, 104,000 range)");
    expect(html).toContain("indices 1–10400000");
    expect(html.match(/Show child datasets/g)?.length).toBe(2);
    expect(renderToStaticMarkup(<FollowList net={1} follows={[]} onAuth={() => {}} />)).toBe("");
  });
  it("pages without a form of its own, so that it can sit in another view's form", () => {
    const html = renderToStaticMarkup(<form><FollowPage net={1} follow={4} start="150" onAuth={() => {}}>{() => null}</FollowPage></form>);
    expect(html.match(/<form/g)?.length).toBe(1);
    expect(html).toContain('value="150"');
    expect(html.match(/type="button"/g)?.length).toBe(4);
  });
});
