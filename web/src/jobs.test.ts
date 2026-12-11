import { expect, it } from "vitest";
import { newlyFinished, timerPolicy } from "./jobs";

it("submits a timer policy with either or both timeouts", () => {
 expect(timerPolicy("2", "")).toEqual({request_timeout_seconds: "2"});
 expect(timerPolicy("", "30")).toEqual({max_request_timeout_seconds: "30"});
 expect(timerPolicy("2", "30")).toEqual({request_timeout_seconds: "2", max_request_timeout_seconds: "30"});
 expect(timerPolicy("", "")).toBeNull();
});

it("reports each job once when it leaves the queue", () => {
 const seen = new Set<number>();
 expect(newlyFinished([{id: 1, status: "running"}, {id: 2, status: "succeeded"}], seen).map(j => j.id)).toEqual([2]);
 expect(newlyFinished([{id: 1, status: "failed"}, {id: 2, status: "succeeded"}], seen).map(j => j.id)).toEqual([1]);
 expect(newlyFinished([{id: 1, status: "failed"}], seen)).toEqual([]);
});
