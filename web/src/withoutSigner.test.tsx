import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import type { Schemas } from "./api/client";
import { apply, empty } from "./replay";
import type { Record } from "./replay";
import { ReplayStates } from "./views/VisualReplay";
import { WithoutSignerCell, WithoutSignerRuns } from "./withoutSigner";

const run = { run: "run-2", first_line: 19, last_line: 21, from_t: "2023-11-14T22:13:22.1Z", to_t: "2023-11-14T22:13:22.2Z", stopped: true };
const start: Record = { input: "events", line: 19, node: "0xaa", run: "run-2", profile: "wbft@events-v1", source: "event", level: "event", t_wall: run.from_t, kind: "NODE_START", height: "", round: "", view_inferred: false, without_signer: true, fields: {} };

it("says from when to when the same node ran without its signer", () => {
  const html = renderToStaticMarkup(<WithoutSignerRuns runs={[{ node: "0xaa", run }]} />);
  expect(html).toContain("0xaa ran without its signer from 2023-11-14T22:13:22.1Z to 2023-11-14T22:13:22.2Z (run run-2, source lines 19–21).");
  expect(html).not.toContain("no stop record");
  expect(renderToStaticMarkup(<WithoutSignerRuns runs={[{ node: "0xaa", run: { ...run, stopped: false } }]} />)).toContain("no stop record");
  expect(renderToStaticMarkup(<WithoutSignerRuns runs={[]} />)).toBe("");
});

it("marks the replay state for that run only", () => {
  const s = empty("0xaa");
  apply(s, start);
  expect(s).toMatchObject({ without_signer: true, online: true, engine_active: null });
  expect(renderToStaticMarkup(<ReplayStates states={[s]} onPoint={() => {}} />)).toContain("without its signer");
  const { without_signer: _, ...signed } = start;
  apply(s, { ...signed, run: "run-3" });
  expect(s.without_signer).toBe(false);
  expect(renderToStaticMarkup(<ReplayStates states={[s]} onPoint={() => {}} />)).not.toContain("without its signer");
});

it("explains a vote that is not evaluated", () => {
  const source = { kind: "event", input: "events", ordinal: 22, node: "0xaa", run: "run-3", t_wall: "2023-11-14T22:13:23.2Z" };
  const cell: Schemas["MissingCell"] = { index: "3", height: "3", round: "0", validator: "0xaa", phase: "PREPARE", class: "UNKNOWN", reason: "node_without_signer", strength: "unavailable", quorum: 3, receiver_coverage: 0, sends: 0, accepted: 0, rejected: 0, unlinked_receipts: 0, evidence_count: 2, seals: [],
    evidence: [{ role: "without_signer_start", source }, { role: "without_signer_end", source: { ...source, ordinal: 27, t_wall: "2023-11-14T22:13:23.4Z" } }] };
  const html = renderToStaticMarkup(<WithoutSignerCell cell={cell} />);
  expect(html).toContain("0xaa ran without its signer from 2023-11-14T22:13:23.2Z to 2023-11-14T22:13:23.4Z (run run-3)");
  expect(html).toContain("does not count as a missing vote");
  expect(renderToStaticMarkup(<WithoutSignerCell cell={{ ...cell, reason: "insufficient_evidence" }} />)).toBe("");
});
