import type { Schemas } from "./api/client";

type Run = Schemas["LogsRunWithoutSigner"];
export type NodeRun = { node: string; run: Run };

/** A run without a signer is a time in which the same node could not vote. It is neither another node nor a silent validator. */
export function WithoutSignerRuns({ runs }: { runs: NodeRun[] }) {
  return <>{runs.map(({ node, run }) => <p key={`${node}:${run.run}:${run.first_line}`} className="without-signer">{node} ran without its signer from {run.from_t} to {run.to_t} (run {run.run}, source lines {run.first_line}–{run.last_line}).{!run.stopped && " The run has no stop record; the end is its last record."} The node could not vote in this run. The run does not count as missing votes.</p>)}</>;
}

/** The evidence of a vote that is not evaluated because the node had no signer. */
export function WithoutSignerCell({ cell }: { cell: Schemas["MissingCell"] }) {
  const at = (role: string) => cell.evidence.find((e) => e.role === role)?.source;
  const start = at("without_signer_start"), end = at("without_signer_end");
  if (cell.reason !== "node_without_signer" || !start || !end) return null;
  return <p className="without-signer">{cell.validator} ran without its signer from {start.t_wall} to {end.t_wall} (run {start.run}) and recorded this block in that run. A run without a signer cannot vote, and no other record of this node settles the vote. The vote is not evaluated; it does not count as a missing vote.</p>;
}
