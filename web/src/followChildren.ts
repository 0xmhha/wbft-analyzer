import type { Schemas } from "./api/client";

type Follow = Schemas["StoreFollowSummary"];

/** A follow's child datasets: how many, of which kinds, over which indices. */
export function followChildrenText(f: Follow): string {
  if (f.children === 0) return "no child datasets of these kinds";
  const kinds = f.kinds.map((k) => `${k.count.toLocaleString("en-US")} ${k.kind}`).join(", ");
  return `${f.children.toLocaleString("en-US")} child datasets (${kinds}) · indices ${f.from_index}–${f.to_index}`;
}

/** A follow and its child datasets in one line. */
export function followSummaryText(f: Follow): string {
  return `${f.name} · ${followChildrenText(f)}`;
}
