import { type ReactNode, useEffect, useState } from "react";
import { get, type Schemas } from "../api/client";
import { followChildrenText, followSummaryText } from "../followChildren";
import { Pending, useLoad } from "../ui";

type Dataset = Schemas["StoreDataset"];
type Follow = Schemas["StoreFollowSummary"];

// The dataset list summarizes the child datasets of each follow (its header and observation
// captures, two per committed batch) instead of listing them; these components page them.

/** One page of a follow's child datasets of the kinds, from index start, with paging controls. */
export function FollowPage({ net, follow, kind, start, onAuth, children }: {
  net: number; follow: number; kind?: string; start?: string; onAuth: () => void; children: (datasets: Dataset[]) => ReactNode;
}) {
  const [cursors, setCursors] = useState<string[]>([]);
  const [from, setFrom] = useState(start ?? ""), [draft, setDraft] = useState(start ?? "");
  const cursor = cursors.at(-1);
  const page = useLoad(() => get("/v1/networks/{net}/datasets", { path: { net }, query: { follow, ...(kind ? { kind } : {}), ...(cursor ? { cursor } : from ? { from } : {}) } }), [net, follow, kind, from, cursor]);
  const data = page.state === "done" ? page.data : null;
  const summary = data?.follows[0];
  const go = (index: string) => { setFrom(index); setDraft(index); setCursors([]); };
  return <div className="follow-children">
    {summary && <p>{followSummaryText(summary)}. Batch order, 100 per page.</p>}
    {/* Not a form: a page can sit inside another view's form. */}
    <div className="controls">
      <label>From index <input value={draft} onChange={(e) => setDraft(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); if (/^\d+$/.test(draft)) go(draft); } }} placeholder="first batch" inputMode="numeric" /></label> <button type="button" disabled={!/^\d+$/.test(draft)} onClick={() => go(draft)}>Go</button>{" "}
      <button type="button" disabled={!summary?.to_index} onClick={() => summary?.to_index && go(summary.to_index)}>Latest batch</button>{" "}
      <button type="button" disabled={!cursors.length} onClick={() => setCursors(cursors.slice(0, -1))}>Previous page</button>{" "}
      <button type="button" disabled={!data?.next} onClick={() => data?.next && setCursors([...cursors, data.next])}>Next page</button>
    </div>
    <Pending load={page} onAuth={onAuth} />
    {data && children(data.datasets)}
  </div>;
}

/** The follows of a dataset list, each with its children behind a page; action is offered on each child. */
export function FollowList({ net, follows, kind, start, onAuth, action }: {
  net: number; follows: Follow[]; kind?: string; start?: string; onAuth: () => void; action?: (d: Dataset) => ReactNode;
}) {
  const [open, setOpen] = useState(0);
  if (follows.length === 0) return null;
  return <>
    <table aria-label="Follows and their child datasets"><thead><tr><th>Follow</th><th>Status</th><th>Child datasets</th><th></th></tr></thead><tbody>{follows.map((f) => <tr key={f.dataset_id}>
      <td>{f.name}</td><td>{f.status}</td><td>{followChildrenText(f)}</td>
      <td><button type="button" aria-expanded={open === f.dataset_id} onClick={() => setOpen(open === f.dataset_id ? 0 : f.dataset_id)}>{open === f.dataset_id ? "Hide" : "Show"} child datasets</button></td>
    </tr>)}</tbody></table>
    {open !== 0 && <FollowPage key={open} net={net} follow={open} kind={kind} start={start} onAuth={onAuth}>{(datasets) => datasets.length === 0 ? <p>No child datasets on this page.</p> :
      <div className="table-scroll"><table aria-label="Child datasets of the follow"><thead><tr><th>Dataset</th><th>Kind</th><th>Status</th><th>Processed</th><th>Error</th>{action && <th></th>}</tr></thead><tbody>{datasets.map((d) => <tr key={d.id}>
        <td>{d.name}</td><td>{d.kind}</td><td>{d.status}</td><td>{d.progress}</td><td>{d.error}</td>{action && <td>{action(d)}</td>}
      </tr>)}</tbody></table></div>}</FollowPage>}
  </>;
}

/**
 * Datasets of a kind to choose from: those outside follows, or a page of one follow's children.
 * children renders the choice for the datasets on offer.
 */
export function DatasetChoices({ net, kind, onAuth, children }: { net: number; kind: string; onAuth: () => void; children: (datasets: Dataset[]) => ReactNode }) {
  const groups = useLoad(() => get("/v1/networks/{net}/datasets", { path: { net }, query: { kind } }), [net, kind]);
  const [follow, setFollow] = useState(0);
  useEffect(() => setFollow(0), [net, kind]);
  if (groups.state !== "done") return <Pending load={groups} onAuth={onAuth} />;
  const { datasets, follows } = groups.data;
  return <>
    {follows.length > 0 && <label>Datasets from <select value={follow} onChange={(e) => setFollow(Number(e.target.value))}>
      <option value={0}>Outside follows ({datasets.length.toLocaleString("en-US")})</option>
      {follows.map((f) => <option key={f.dataset_id} value={f.dataset_id}>{followSummaryText(f)}</option>)}
    </select></label>}
    {follow ? <FollowPage key={follow} net={net} follow={follow} kind={kind} onAuth={onAuth}>{children}</FollowPage> : children(datasets)}
  </>;
}
