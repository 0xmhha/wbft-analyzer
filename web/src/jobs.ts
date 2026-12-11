import type { Schemas } from "./api/client";

type TimerPolicy = Schemas["WhatifPolicy"];

/** The server accepts a request timeout, a maximum, or both; never neither. */
export function timerPolicy(request: string, maximum: string): TimerPolicy | null {
 const out: TimerPolicy = {};
 if (request !== "") out.request_timeout_seconds = request;
 if (maximum !== "") out.max_request_timeout_seconds = maximum;
 return Object.keys(out).length ? out : null;
}

/** Jobs that left the queue since the last poll; each is reported once. */
export function newlyFinished<T extends {id: number; status: string}>(jobs: T[], seen: Set<number>): T[] {
 const out = jobs.filter(j => j.status !== "queued" && j.status !== "running" && !seen.has(j.id));
 for (const j of out) seen.add(j.id);
 return out;
}
