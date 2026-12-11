import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import type { Schemas } from "./api/client";
import { SelectedMessageEvidence } from "./views/Messages";

it("shows the deferred source of a selected message record", () => {
 const record = {input: "journal", file: "seg-1", ordinal: 3, type: "frame", node: "n1", run: "second-writer",
  deferred_origin: {origin: {writer_run: "first-writer", capture_id: "9007199254740993"}, status: "verified", receipt_mono_ns: "9"}} as unknown as Schemas["MessagesRecord"];
 const html = renderToStaticMarkup(<SelectedMessageEvidence net={1} dataset={2} record={record} onAuth={() => {}}/>);
 expect(html).toContain("Deferred message source: verified");
 expect(html).toContain("another writer clock; elapsed time is unavailable");
});
