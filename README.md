# wbft-analyzer

wbft-analyzer loads what WBFT networks record and shows how consensus ran.
Its inputs come from the other WBFT repositories:

- block headers (participation, proposers, epochs) over RPC;
- node logs, the consensus event streams and the message journals of
  [wbft](https://github.com/0xmhha/wbft) nodes;
- the JSON reports of [wbft-inspector](https://github.com/0xmhha/wbft-inspector),
  the only source of verdicts: the analyzer does not decide requirements
  itself, it places the inspector's verdicts and observations on the
  timelines it derives.

The data goes into PostgreSQL; derived tables (participation matrix, round
timelines, message latency, observation trends) are served over a REST API
to a static web front end.

## Status

The analyzer is built in stages; the A0 foundation is complete:

| Stage | Content | State |
|---|---|---|
| A0 | command skeleton, inspector report loader with the public-build checks, PostgreSQL store, observation trends and alerts, API and front-end skeleton | complete |
| A1 | header analysis: participation, proposers, epochs | implemented and validated on real testnet/G7 inputs |
| A2 | node logs and chainbench runs | run ingestion, metadata timelines, round causes, inspector source overlay and phase latency implemented; visual replay and independent-run baseline comparison implemented |
| A3 | wbft event streams and mixed networks | message matching, clock models, latency views and follow implemented; full acceptance in progress |
| A4 | governance history | bounded RPC captures, source provenance, header/epoch links and read-only views implemented; full acceptance in progress |
| A5 | private builds and comparisons | private overlay admission and dataset export implemented; comparisons pending |

`wbft-analyzer help` lists the commands and their available options.

Built so far:

- `wbft-analyzer ingest reports --db DSN FILE ...` loads inspector reports:
  the public-build checks, one copy per file, and the observation rates of
  each report added to the trends of its network, with the network's alert
  rules evaluated and their webhooks told of state changes. Webhooks are
  posted to public addresses only, directly (not through an HTTP proxy of
  the environment) and without following redirects; `--webhook-allow
  10.20.0.0/16,127.0.0.1` names the networks beside them that a receiver
  may be on. `serve` takes the same option.
- `wbft-analyzer ingest range --db DSN --rpc URL --config CONFIG.json
  --from N --to M --name DATASET --node NODE` imports a bounded header
  range and its child. Use `--blocks DIR` instead of `--rpc` for
  zero-padded block RLP files. Configuration is explicit and must name
  the RPC chain ID. Batches contain at most 100 headers, are limited to
  five per second, and retry transport/server failures. Optional RPC
  capabilities are probed. Repeat a name and immutable range/config to
  resume without duplicating canonical facts; another node adds its own
  copies. Dataset status, progress, failure and available nodes are exposed.
  A canonical conflict fails the batch rather than overwriting it.
- `wbft-analyzer ingest run --db DSN --manifest RUN.json` streams JSON
  node logs using the generated `gstable@740526d03` profile or the pinned
  WBFT profile. `--chainbench DIR --rpc URL --name DATASET` reads a local
  formatVersion 3 workspace and independently obtains the network identity
  from RPC. It does not copy launch commands or key paths. Use `--from_t`
  and `--to_t` for a bounded scenario window in chainbench mode, or put them
  in the manifest. Input hashes, captured byte counts and profile hashes
  and the normalizer version bind the dataset. Repeating a complete import skips it; an interrupted or
  failed import can retry the same immutable inputs. A different input or
  network requires another name. Unknown phrases/malformed records leave
  diagnostic counts and a failed status, without storing their raw values.
  Only metadata is persisted; payload, data, arbitrary errors and nested
  objects are removed at both source and store boundaries.
- `wbft-analyzer serve --db DSN` serves the REST API under `/v1`: networks,
  reports with their results and observations (and `POST /v1/reports`,
  the same loader), observation trends, alert rules (`PUT` replaces a
  network's set) and alert states. It listens on `127.0.0.1:8080` and
  then answers only to a loopback host name; another address needs
  `--auth token`, a bearer token taken from `$WBFT_ANALYZER_TOKEN`. The
  server speaks plain HTTP: reach it over a network through a TLS proxy.
- The API is described by an OpenAPI 3.1 document, built from the route
  table and the Go types of the answers. It is served at
  `GET /v1/openapi.json` and committed as `api/openapi.json` for the front
  end's type generation. After changing the API, rewrite the committed copy
  with `go test ./internal/api -run TestOpenAPIDocument -update`. The tests
  check every answer they receive against the document.

A local PostgreSQL for development and the integration tests:

```
docker compose -f deploy/postgres/compose.yaml up -d
WBFT_ANALYZER_TEST_DSN='postgres://analyzer:analyzer@127.0.0.1:5433/analyzer?sslmode=disable' go test ./...
```

`scripts/dump-check.sh SOURCE_DSN TARGET_DSN OUT_DIR` loads a set of
reports and real public header fixtures, saves the database with `pg_dump`, restores the dump into another
database and checks that the API answers the same from both; CI runs it
on two PostgreSQL servers and keeps the dump as the `analyzer-dump`
artifact. A dump restores with
`pg_restore --no-owner --dbname=DSN analyzer.dump` and opens with `serve`.

## Web front end

`web/` is a static React/d3 page that `serve` delivers at `/`. It
shows loaded networks, header participation/proposers/epochs, the inspector's verdicts across reports, and
observation trends with their alert rules. Its API types are generated from
`api/openapi.json` (`npm run gen`). `npm run build` writes it to
`internal/web/dist/app`, which `go build` embeds. A binary built without
that step (for example by `go install`) serves the API only, and answers its
pages with 503.

The verdict overlay distinguishes partly passed requirements with a
half-filled circle and a `partly passed` label. These are `CANNOT_DECIDE`
results whose coverage has passed and undecided instances, with no failed
instance; they remain undecided. Other undecided results are hatched.

```
cd web && npm ci && npm run build && cd ..
go build ./cmd/wbft-analyzer
```

For development, `npm run dev` serves the page with hot reload and sends
`/v1` to a `wbft-analyzer serve` on `127.0.0.1:8080`.

## Build and test

```
go build ./...
go test ./...
```

Go 1.26.8 or later.


## Required analysis features

The analyzer must support the following WBFT consensus analysis workflows.
These features are required for A2/A3 completion; the A0 report views cover
only report analysis.

| Feature | Required behavior | Stage |
|---|---|---|
| Network and dataset management | Run datasets, input selection, ingestion status/errors/retry and repeatable imports | A2 |
| Consensus timeline and evidence | Node swimlanes by height/round, zoom/pan, node/phase/message filters, cursor pages, event details and linked source evidence | A2/A3 |
| WBFT message analysis | PRE-PREPARE, PREPARE, COMMIT and ROUND-CHANGE; local/direct/relay paths; full height/round values; generated API types | A2/A3 |
| Pairwise, time-series and end-to-end latency | Directed node pairs by message type and height/round; round entry, proposal acceptance, quorum, decision and import intervals | A2/A3 |
| Message latency statistics and slow samples | p50/p90/p95/p99 with sample counts, threshold filters, paginated samples and evidence links | A3 |
| Network distributions, node statistics and rankings | Histograms, standard deviation, sends/receives/unmatched counts and bottleneck candidates | A3 |
| Latency heatmaps and pair details | Directed heatmaps, distributions, rankings, pair/node details and time series sharing the same filters | A3 |

WBFT participation comes from header seals and consensus events. Local
intervals use monotonic time; cross-node measurements carry the clock model
and matching strength. Link, node and key matches remain distinguishable.
Unknown clocks, skew, journal gaps, negative samples and missing inputs
must be visible; missing observations do not imply zero latency or failed
delivery. An overall percentile is computed from samples, not by averaging
pair percentiles. API, stored data, views and evidence links must be checked
against real runs before these workflows are marked complete.

## Message metadata inputs

`ingest messages --db DSN --manifest FILE` accepts immutable journal
or R-01 frame directories, or typed downloader notification directories. The manifest format is
`wbft-analyzer-messages/1`, with `name`, a `network` (`chain_id`,
`genesis_hash`, `name`), `clock` and `inputs` (`id`, `kind`, `node`, `path`).
`node` is the recording node's consensus address; paths are local-only.
`kind` is `journal`, `frames` or `sync_notifications`. `clock.model` is `unknown`, `shared-host`
or `ntp`; only `ntp` takes a required nonnegative `skew_ms` bound.
An optional input `sha256` checks the canonical, sorted file manifest hash.

Optional `from_t` and `to_t` (RFC 3339, both or neither, inclusive) store only
the records of a time window; they apply to journals only. Give a run manifest
the same `from_t` and `to_t` to select its events: a core step is kept or
dropped as a whole on both sides, by the entry time that its events carry. The
completion before the first kept step stays, because it bounds the clocks of
that step, and so does the identity record of each run. The whole journal is
still read and checked, and the statistics describe the whole journal, but each
run that lost records counts as a partial run. Commands that need a complete
recording refuse such a dataset. In a journal without entry times a bound that
falls within a step can leave that step on one side only; the association is
then refused, never guessed.

To retain original inputs for subsequent replay, pass `--inputs-dir DIR`.
The directory must be private (mode 0700); a missing directory is created.
Files are copied as `DIR/datasets/TOKEN/<sha256>` with mode 0600 and verified against the
manifest fingerprint. Objects are published without overwriting existing
files; existing objects must verify too. Content that several inputs share is
stored once. Files get their final names in batches, after their content is
durable, so an interrupted import leaves no partial object under such a name.
Each file is bounded to 256 MiB and a retention request to 16 GiB. Keep this
directory outside the checkout.
PostgreSQL migration 16 stores only file names, SHA256, sizes and local paths
in `input_files`; paths and bytes are not exposed through HTTP. Retention
can be added to a completed metadata import using the same manifest and
storage directory. Retention does not prove replay input completeness.
A database dump does not contain these objects; back up the private directory
separately and preserve its path for replay lookups.

The journal reader and message codec come from the pinned WBFT module.
Only decoded metadata, source file hashes and original positions enter
PostgreSQL. Signer recovery does not assert validator membership. Payloads,
step input bytes, configuration, remote endpoints and arbitrary error text
are excluded. R-01 payload hashes and sizes are checked before decoding;
missing payloads and unknown peers remain explicit. Journal gaps and
monotonic regressions are diagnostics. Inherited R-01 timestamps are marked
separately from recorded frame timestamps. An absent R-01 write error is
`no_error_recorded`, not proof of a successful write.

R-01 accepted own-message evidence links signed bytes to an accepted
self outcome and its original internal input. The reader checks writer run,
engine, step, message identity, recovered self signature and unique source
references before emitting these records. Malformed references, missing source
records, gaps or changed frame files fail this evidence without publishing a
partial source chain. The messages page opens each original outcome or input
by file ordinal, while preserving the original sequence as an exact string.
Journal segment and byte positions identify the raw evidence to audit; the
links prove neither a particular asynchronous send call nor peer delivery.

Damage or a torn final journal record retains the readable prefix for legacy
inputs and fails the dataset. Retrying the same immutable input compares existing
rows and inserts no duplicates; repairing or extending an input needs a
new dataset name. The reader bounds journal segments to 256 MiB, frame
lines to 4 MiB, payload decoding to 16 MiB and frame sequence tracking to
one million records per input. Artifact symlinks are refused.

The messages page shows dataset status, file provenance, diagnostics,
source-ordered cursor pages, full height/round filters and record details.
Read APIs are `messages/inputs` and `messages/records` below a network's
dataset route. Cursors bind the dataset snapshot and filters. This input
and evidence path does not yet pair node-to-node messages, estimate clock
skew, classify missing votes or perform closed execution replay.

## Public scope

The analyzer only accepts reports of the public inspector build for the
requirements of the public specification; a report naming anything else is
refused as a whole. It shows improvement IDs as given and carries no
description of them.

## License

LGPL-3.0-or-later. See `LICENSE` and `COPYING`.

## Header analysis

Network participation at height h is the previous prepare/commit bitmap of
h+1, interpreted in V(h). Own seals are dataset/node copies, which the WBFT
block hash excludes. A missing child stays unknown. Genesis has no voting
participation. Inclusion rates expose eligible/known/unknown denominators;
a rate is unavailable when an eligible height is unknown. Proposer rotation
and earlier opportunities use wbft's validator policy; a Coinbase difference
is an observation and carries no analyzer verdict. Full header numbers and
canonical uint64 indices are separate decimal strings in the API and UI.

`go.mod` pins the wbft module; `internal/reexec/core-pin.json` has its full
commit. The module supplies codec, header validator lookup, proposer rotation
and epoch recomputation. Epoch candidates and the
selected BLS keys are reconstructed from the header, without an execution
state oracle; `matched_header_inputs` explicitly states this limit. Epoch
panels show diligence, selection order and changes between stored headers.
The participation matrix splits governing epochs, has bounded height pages,
node-copy selection and inspector evidence pointers. Previous-seal evidence
selects the preceding height; payload/state values are not persisted.

Validation on 2026-10-13: public testnet heights 22044761..22144760 plus the
child, 100000 requested headers in 289.409 s (345.5 headers/s). All 98 windows
of up to 1024 heights agree per validator with `istanbul_status` previous
prepare/commit totals. All 714 epoch blocks match the header-reconstructed
inputs. Stored facts are 106.1 MiB; tables plus indexes are approximately
289 MiB (147 MiB heights, 76 MiB seals, 65 MiB copies, 1.2 MiB epochs).
Real G7 nodes independently imported heights 1..160 plus the child:
canonical heights (161), seals and epoch 140 are shared, while each node
retains 161 copies. Actual inspector main 2b790c3 reports were imported
for the same testnet/G7 inputs. Evidence matches full heights, canonical
own/child hashes, validator addresses and the selected node; another fork
or node does not mark the cell. The seven implemented content checks pass,
node-key binding is partly decided and other selected P0 checks remain not
run. This does not claim completion of all inspector P0 requirements.

## Run timelines (A2 in progress)

The events view lists run datasets, import diagnostics and immutable input
hashes. It shows node swimlanes and a source-linked event table with wall
clock zoom/pan, node/kind/message/full-height/full-round filters and cursor
pages. A selected source outside the current page can be fetched directly
by its input ID and original line number. Heights and rounds remain decimal
strings. Logs have no monotonic timestamps and do not prove coverage,
missing delivery or a successful wire write. Timestamps may arrive out of
order; their counts are shown without asserting clock skew.

`GET /v1/networks/{net}/datasets/{dataset}/rounds/distribution` reports
per-node/profile decision claims deduplicated by height, and round entries
with cause evidence. Causes are recorded or log-correlated within the same
engine run and height; unknown is preserved. A node's decision claims are
not pooled into one network distribution. Header decision rounds remain
the network-level source. Queries use an explicit wall-time window of at
most 24 hours and at most 100,000 relevant round-analysis records.

A real local G7 run covered normal progress, one proposer stop, two
consecutive proposer stops and a node restart. All original seven files
(1.71 GB) normalized without unknown phrases or malformed records. The
scenario window stored 38,302 events in 55.94 seconds after input-hash preflight. Height 5542 entered
round 1 (five timeout and one F+1 causes); height 5565 entered rounds 1 and
2 (five timeout causes each). Uninterrupted observer nodes claimed rounds
0:70, 1:2, 2:2, agreeing with RPC for those 74 heights. Timestamp ordering
regressions were retained as diagnostics. The committed regression input
is a sanitized, incomplete metadata excerpt of those two heights; it does
not replace the original real-run validation.

Inspector source overlay, node phase latency, visual replay/keyframes and
independent-run baseline comparison are implemented. Complete I2 checker
coverage and A3 message/clock integration remain separate. A3 message matching, directed latency and
follow-mode acceptance are also pending.

## Inspector log evidence

Run timelines can resolve inspector observation pointers to exact log
records. Reports retain only input ID, kind, node, SHA256 and profile;
input paths and launch metadata are discarded. A source jump requires
matching network identity, file SHA256, node, profile (when declared),
original line and height (when declared). Different, missing and ambiguous
sources remain unavailable. The report and dataset input names may differ;
content identity maps them without guessing between duplicate copies.

Selecting a matched pointer highlights its event, adds its node lane when
outside the page filter, and moves the time window when needed. The UI
shows resolution status and the source hash. Header-copy selection lists
only nodes with actual stored copies, separate from log-only inputs.

An independent legacy G7 report matches all 68 representative pointers
from 32 round-change and four engine-restart observations to the original
run inputs. Legacy coverage is not declared complete, so the report's
existing requirements remain 33 undecided and 32 not run. This observation
overlay is not a claim of full I2 checker coverage or A2 completion.


## Node phase latency

The run view provides phase statistics, histograms, cursor-page time series,
node p95 bottleneck candidates and source-linked samples. Summary and sample
endpoints are `/v1/networks/{net}/datasets/{dataset}/phases/summary` and
`/phases/samples`. They require `from_t`/`to_t` (at most 24 hours); optional
filters are node, full height, full round and metric. Sample pages additionally
accept clock, status, percentile threshold, limit (1..1000) and a filter-bound
cursor that also binds the derived snapshot. Appended source records invalidate
a previous cursor. A threshold requires one metric and a wall or monotonic clock.

| Metric | Start | End |
|---|---|---|
| preprepare | ROUND_ENTER | PREPREPARE_ACCEPT |
| prepare_quorum | PREPREPARE_ACCEPT | QUORUM PREPARE |
| commit_quorum | QUORUM PREPARE | QUORUM COMMIT |
| commit | QUORUM COMMIT | decision |
| import | decision | imported head |
| round_to_decision | ROUND_ENTER | decision |
| round_to_import | ROUND_ENTER | imported head |

For the WBFT profile, decision is FINALIZE_HANDOVER and import is NEW_HEAD,
following the engine's phase metric boundaries. In the legacy log profile,
NEW_HEAD means "block proposal committed", so it establishes decision only;
"handle final committed" does not prove import. Import remains missing.
Unknown profiles are not assigned phase boundaries.

Pairing stays within the same node, input, engine run, height and round;
round and engine boundaries reset anchors. Repeated markers retain the first
source and expose an attempt-level duplicate count. The query includes context
back to each input/run's latest round or engine boundary before its first
selected record, with a 100,000 relevant-record cap. Samples are selected by
end wall time, or available start/attempt time when an endpoint is missing.
Source events outside the current filtered cursor page can be opened directly.

Measurements with two monotonic stamps use those stamps; one absent stamp is
missing_clock and does not silently fall back to wall time. Legacy logs have
no monotonic timestamps. Negative, missing and invalid-clock samples remain
visible and are excluded from valid statistics. Full integers remain strings.
Percentiles use nearest rank on raw valid samples (including overall groups),
standard deviation is population-based, and histogram counts equal valid
sample counts. Clock groups are separate. A bottleneck rank identifies observed
latency, not its cause. Cross-node matching and clock correction belong to A3.

The real G7 scenario window produced 3,689 measurements, including incomplete
attempts at the boundaries and proposer stops. Original-line timestamps and
raw-sample percentile/statistic calculations are independently checked; import
is unavailable for this source profile. This does not establish A2 replay or
complete event coverage.



### Comparing independent run phases and rounds

On the events page, choose **Compare run phases and round distributions**,
select 2–16 completed runs, and enter the same numeric full-height interval
and one phase metric. The optional observer filter narrows the source scope.
To compare independently recorded networks, explicitly enable **Include runs
from independent networks**. Each result retains its network ID, chain ID,
genesis hash, input identity and source hash. Interpret the numeric interval
as a benchmark alignment across those independently configured networks.

The read-only endpoint is:

```
GET /v1/networks/{net}/phases/comparison?datasets=1,2&from=6&to=55&metric=round_to_decision
```

Add `cross_network=1` to permit run IDs from other networks. Reused
node/profile/source hashes across selected runs are rejected. The interval
contains at most 100000 heights, and the entire request can read at most
100000 relevant phase and engine-boundary records. Narrow the range or
observer filter when the request exceeds that bound.

Latency distributions stay separate for each run, node, profile and clock.
Percentiles use the raw valid measurements in that group. The charts use a
common scale within each clock and show p50, p95 and p99; the first 32 groups
are plotted, with every group retained in the table. Missing endpoints,
negative measurements, invalid clocks and heights with no observed attempt
remain explicit. Recorded round counts have their own known, unknown and
missing head-claim counts.

Input hashes and up to 64 first-per-node/profile/clock/status examples per run
link back to their original start and end events. Example truncation is
reported separately and leaves the full statistics and coverage unchanged.
These descriptive measurements alone do not establish a causal improvement
or a conformance verdict.

### Comparing windows around a reported activation

On the events page, select a run and expand **Compare phases around a reported
rule activation**. Choose a completed observation capture from this network,
a rule it explicitly reports, and the number of heights on either side.
The earlier window excludes the declaration's `from` height; the later window
includes it. The earlier window stops at zero and is absent when `from` is zero.
The combined interval contains at most 100000 heights and the request reads
at most 100000 relevant context records across both windows.

`GET /v1/networks/{net}/datasets/{dataset}/phases/activation` accepts `capture`,
`key`, `before`, `after`, `metric` and an optional `node`. The selected declaration
must agree with the capture's retained normalized `wbft_nodeInfo` call, node
identity, chain and genesis. Missing declarations, unavailable or inconsistent
sources, incomplete datasets and foreign-network captures are refused.

The response and screen preserve the declaration's source hash, snapshot and
original request ordinal, along with each window's raw-sample distributions,
round claims, height coverage and bounded original measurement examples.
Charts share a scale within each clock. A capture node is not inferred to be
a run observer, and the reported schedule does not independently prove
historical execution or a causal improvement.

## Visual replay

Run manifests accept input kind `events` for the pinned WBFT events-v1 schema,
or `log` (the default) for implementation-profile logs. Event files preserve
node/run/sequence, full height/round, monotonic timestamps and step metadata;
duplicate keys, identity mismatches and repeated/decreasing sequence numbers
are refused. A node may run without its signer between other runs, as described
below. Gaps and clock regressions remain diagnostics. Event normalization
is separately versioned; bytes, payloads and arbitrary error text are excluded
at both source and persistence. A source file is not proof of complete coverage.

Native `BUILD_HANDOVER`, `BUILD_STARTED`, and `BUILD_FINISHED` events retain an
explicit build identity within the original input, node, and writer run. Select
a build event in Events to open every matching source candidate, or use
`GET /v1/networks/{net}/datasets/{dataset}/events/{input}/{line}/build`.
Only unique, ordered boundaries in a complete input without recorded gaps yield
an assembly-start-to-submission interval. Duplicate and incomplete candidates
remain visible. A submitted status describes the application call boundary;
it does not establish consensus acceptance.

Scenario fitting version 3 uses these actual assembly boundaries instead of
subtracting a declared wait. Known replacement, cancellation, and failure
outcomes remain separate from successful timing samples. The current simulator
does not model the application's serial request queue, so those outcomes keep
the application model incomplete. Reingest older event datasets to retain the
new metadata before fitting; existing stored datasets are not silently upgraded.

Run ingestion builds a recorded-state projection with per-node keyframes at
height and lifecycle boundaries and every 1,024 records. Existing datasets can
be indexed with `reindex replay --db DSN --dataset ID`. The projection records
view, state, timer generation, observed quorum counts, partial backlog and the
last imported head or legacy decision claim. It does not execute consensus
rules. A message's view never replaces the node's view. Stale expirations and
cancellations of other generations cannot remove the active timer. A backlog
drop removes an entry only when its recorded reason names a queued entry
(`not_member`, `OLD`, `INVALID`, `TOO_FAR`); `own`, `duplicate` and `full`
drops were refused before queuing and leave the count unchanged. A drop
without a recorded reason, as in events normalized before version 14, makes
the count partial.

`GET /v1/networks/{net}/datasets/{dataset}/replay/window?from_t&to_t&node`
returns up to 100,000 metadata records with state immediately before the window.
`/replay/keyframe?node&t` folds the nearest preceding snapshot and a bounded tail
through t. The wall-time axis retains nanoseconds and deterministic input/line
ties. Optional `to_input` and `to_line` select an exact inclusive source endpoint
at `to_t`, including a cut within equal timestamps. Stale/missing indexes return
409 until reindexed; oversized windows return 400. GETs do not build indexes.

The run view provides Canvas playback, pause/rewind, source steps by node,
height and round, time or event-proportional speed, selected source loops,
keyboard controls, node states and timer marks, height/round counts, cause
flows and recorded quorum race counts/evidence. Counts are node observations,
not network decisions. Missing state and intermediate counts remain unknown.
A quorum message is linked by the same input/run/step; log-only links are
explicitly inferred. Info-only logs do not produce receive arrows. A3 adds
message pairing, link arrows and cross-node clock/latency analysis.

Real W2 proposer-stop/restart and 103,344-event simulations and real G7 logs
validate ingestion and the projection. Client/server seeks agree at 375
node/time cases across the datasets. An exact 100,000-event source window is
used for laptop Canvas cadence measurements. This validates visual replay;
closed re-execution, what-if and follow-mode acceptance remain separate.


## Independent run baselines

`GET /v1/networks/{net}/rounds/baseline?datasets=ID,ID&from=H&to=H&node=N`
compares 2..16 completed run datasets from the same network over a common
full-height range of at most 100,000 heights. The run view offers the same
selection and displays observer counts, individual rates, mean fraction and
unbiased sample variance/stddev. Source hashes expose provenance; repeated
node/profile/hash copies across selected runs are rejected.

Claims are deduplicated by node/profile/height. Each observer remains separate
from network decisions, and each independent run has equal weight. Rates use
known claims; unknown and missing heights remain explicit. A run with no known
claims contributes no rate, and a single valid run has no sample variance.
These statistics describe the selected runs and do not prescribe a universal
acceptance threshold or infer independent physical execution from a hash alone.

API and persistence verification cover missing observations, unequal known
claim counts, independent source identity and sample variance. Committed
fixtures are explicitly synthetic; original operational evidence stays local.


## Directional message latency

`reindex messages --db DSN --dataset ID` derives metadata pairs for a message
or run dataset. Journal/frame peers identify link direction; event broadcast
and processing records retain node strength; logged tuples retain key strength.
A recovered author is not substituted for a wire peer. Repeated sends/receives,
conflicting views or digests and low64 collisions remain ambiguous. Broadcast groups cover recording nodes without claiming intended recipient
membership. Missing observations do not establish transmission failure. Frame exports without an
explicit successful write remain unconfirmed.

The derived snapshot is committed atomically and is bound to dataset metadata,
progress, status and pairing version. GETs do not reindex. Matching uses the
whole source before window filtering, so an out-of-window retry still prevents
a false unique match. Reindex refuses more than one million source records or
projected endpoints; reads refuse more than 100,000 matching groups. Results
are never silently truncated. Stale indexes return 409.

`/messages/summary` and cursor-paged `/messages/pairs` keep direction, phase,
strength, measurement boundary, local/direct/relay/processing path and clock apart. Percentiles and
histograms use raw valid pairs, including overall and per-node distributions.
Local intervals require same-node/run monotonic stamps. Cross-node intervals
use the declared shared-host clock or NTP uncertainty; unknown clocks retain
raw trends only. Input gaps, partial runs and unavailable diagnostics remain
explicit. Candidate views and immutable source pointers survive ambiguity.
`/messages/source?input&file&ordinal` resolves one original metadata record.

The message latency view connects filters, directional p95 cells, raw-sample
histograms, node statistics and pair/source details. Chart motion is optional
and respects reduced-motion preferences. Event stamps can share one step;
zero elapsed time describes those recorded stamps. This does not complete
arbitrary mixed-log association, physical-link capture, missing-seal classification, follow mode or re-execution.


A message journal can explicitly name one completed native-event companion:

```sh
wbft-analyzer reindex messages --db "$WBFT_ANALYZER_DB" --dataset MESSAGE_ID --events EVENT_ID
```

Both datasets must belong to the same network. Matching names or overlapping
wall times are insufficient: every stepped outcome multiset and its recorded
step clocks must agree across shared node/run identities. Missing or conflicting
anchors refuse the rebuild without replacing the prior index. Runs present in
only one source are counted and excluded from mixed projection. Coverage keeps
both datasets' input IDs and clock/gap diagnostics. Companion deletion or changed
metadata, status or progress invalidates the derived index.

A run that both sources hold can have no message outcome, for example when a
node is observed after it left the validator set. The answer names such a run in
`association.silent_runs` with its role, and excludes it from the projection. It
does not refuse the rebuild when its node started without a signing key, or when
the stored headers show that the node is in none of the validator sets of the
heights that the run entered (`ROUND_ENTER`). A run of a validator, and a run
whose role the sources do not tell, still refuse it; the error names the run and
the reason. Import the headers of these heights first.

Mixed endpoints use the weaker selected side's evidence grade. Repeated copies
at the selected grade remain ambiguous; lower-grade alternative observations
remain diagnostics with source pointers. A wire peer is not substituted for the
message author. Link latency, broadcast-to-receipt and broadcast-to-processing
are different measurement boundaries and have separate distributions; tail
thresholds spanning boundaries require a metric filter.

`/messages/series` uses fixed UTC seconds and full height/round strings. Each
bucket aggregates original valid pairs and preserves all evidence dimensions.
Absent buckets are not interpolated. The series view links a selected point to
its bucket, full view, table and charts, with mouse or keyboard selection. The
API refuses more than 2,000 bucket/view groups instead of truncating results.


`/messages/issues` exposes source observations that could not be projected,
lower-grade alternatives and message observations from unassociated runs.
State and timer records remain coverage rather than missing-message claims.
Pages have at most 1,000 rows and filter by recording node, diagnostic reason
or original source dataset. Cursors bind to a content snapshot of the complete
pair/issue projection and source metadata; changed sources or companions return
409 until reindexing. Identical rebuilt projections retain the same snapshot.
Reindex existing pairing snapshots to version 7 before using this endpoint.

The latency view offers p50/p90/p95/p99 raw tails and up to 20 non-local
directional p95 candidates within each evidence dimension, with valid sample
counts. These are recorded latency candidates, not causal bottleneck verdicts.
An event or log source opens its own dataset, original input/line and exact
source cut in the event/replay view. The cursor seeks through that record,
including records that share a wall timestamp. A filtered-out point remains
absent. Journal/frame pointers still resolve original metadata; they are not
converted into event pointers without association evidence.


The replay view overlays message relationships from its own event run or an
explicitly verified journal companion. `/messages/flow` selects groups whose
complete candidate time range overlaps the window, so a send before the window
and receive after it still remain visible. All candidates affect those bounds,
including candidates beyond the original-pointer preview. The API refuses more
than 2,000 groups; ordinary latency sample filters still use the send timestamp.

Solid lines identify valid link measurements; dashed lines preserve weaker
identity or uncertain clocks. Ambiguous or missing endpoints remain markers.
Only unique valid link endpoints support packet interpolation. The motion
switch and reduced-motion preference disable it while keeping recorded facts.
NTP bands show elapsed uncertainty relative to the recorded send without
correcting node timestamps. Event-ordinal replay retains evidence in the table;
message geometry uses the wall-time axis. Each relationship opens exact original
pointers in the evidence dataset or its verified event companion.

Native event files may append another node run only at a new `NODE_START` with
sequence zero. Original line numbers, timestamps and clock regressions remain
intact. Mixed execution association verifies complete outcome multisets and
both clocks. Step-entry event stamps may lie within adjacent recorded journal
completion stamps; that basis is exposed as `completed_step_interval`. No clock
tolerance or timestamp correction is applied, and absent bounds remain unproven.

A node without a signer may start while its application is behind the
write-ahead log. Its `NODE_START` keeps the head as `app_behind_head` and the
last height the log ended as `app_behind_wal_last_end`; the event view shows
both with the other fields of the selected event.

A `HEALTH` record with `observation_unavailable` means that the node cannot check
or build blocks any more until it is started again. The event view shows the
condition without the error text of the node, which can hold a local path; the
log of the node has the cause. With `validator_set_unavailable` or
`validator_start_generation_exhausted`, a node with `defer_validator_start` waits
for the validator set of the height that the event shows.

Such a run records the zero address as its node. If it is appended to the
event file of a validator, declare the address of the validator as the node of
the input. A run with the zero address is then read as a run of that node
without its signer, if it begins with its own `NODE_START`. The address must
stay the same within a run, and every other address is refused. An input that
is declared with the zero address but holds records of a validator is refused
too; the error names the address to declare.

A run without a signer is marked in its events (`without_signer`) and listed in
the input statistics and in the replay window (`runs_without_signer`) with its
source lines and its earliest and latest time. It never counts as a vote, a
proposal or missing votes of the validator:

- The event view and the replay show the run as a time of the same node.
- The participation analysis below gives `UNKNOWN` with the reason
  `node_without_signer` for a block that the node first recorded in such a run
  and for which no run with the signer proves more.
- Phase timing leaves the run out. Scenario fitting has no model for it and
  reports `runtime_model_unavailable` for the node.


## Recorded vote participation

`reindex missing` stores one explicit canonical index range per event dataset:

```sh
wbft-analyzer reindex messages --db "$DSN" --dataset "$MESSAGES" --events "$EVENTS"
wbft-analyzer reindex missing --db "$DSN" --dataset "$EVENTS" --messages "$MESSAGES" --from 1 --to 55
```

The optional journal must have a verified association with the event execution.
Association separates engine restarts within a node run using recorded engine
boundaries and journal step completions. Pairing version 7 requires a rebuild.
Native event normalization version 4 preserves active validator and sign-floor
metadata; reimport older inputs to obtain these fields.

The vote evidence page distinguishes `SEALED`, `SENT_ACCEPTED_NOT_SEALED`,
`SENT_REJECTED`, `SENT_UNSEEN`, `NOT_SENT` and `UNKNOWN` for each full height,
validator and PREPARE/COMMIT phase. Canonical own-copy or child-carried seals take
priority. Child participation requires the parent hash/index to match; an absent
child cannot establish a network decision round. Own-copy round remains separate.
A recorded send is an attempt, not proof of delivery. Accepted outcomes are local
processing evidence. Complete receiver coverage requires closed native views and
quorum; wire records and imported headers cannot establish this coverage.

Native coverage requires event normalization version 5, which retains inbound-loss
HEALTH conditions. Older or unrecognized normalization cannot establish sender or
receiver coverage; positive seals and recorded sends remain usable. Existing
classification indexes require `reindex missing`. To recover previously discarded
conditions, ingest the original sources under a new dataset name before rebuilding.

`NOT_SENT` requires a closed active native view or a complete active event capture
with matching canonical head bounds and known send identities. A journal step
may supply a lower head checkpoint only after its stepped outcomes are matched
to the same native node/run. Its recorded monotonic clock must lie inside that
closed active event capture and before the later canonical imported head. The
checkpoint must strictly precede the target height; a startup head at the target
cannot establish that the height was captured. Conflicting or ambiguous inputs,
journal gaps, missing clocks and foreign hashes retain unknown classifications.
Journal checkpoints never supply receiver coverage. An observer, open prefix,
lost records or opaque identity remains unknown. Active sign-floor
metadata retains its original node-start evidence. Missing projection version 4
requires an explicit `reindex missing`; older stored indexes are stale. Its
snapshot binds the companion records and all checkpoint headers, including
context outside the displayed range. Exact journal evidence opens in the
message dataset, while event coverage points open in the event run.

Two reasons of `NOT_SENT` name a validator that held back its votes on purpose
because it runs with a key whose earlier votes it may not know. It is not a
fault of the validator, and the votes are still absent:

- `sign_floor`: the height is not above the sign floor of the start record.
- `sign_state_unproven`: the height is above that floor, but the node recorded
  `HEALTH` `sign_floor_skip` for it. The sign state did not yet prove that no
  former process with the same key signed there. A node that starts without its
  sign state records such heights during its catch-up and for about 12 seconds
  after it. The evidence points to the `HEALTH` record.

Sender capture coverage is never counted as receiver coverage. Original event and header pointers remain
available from a selected matrix cell, including a replay link.

Read-only endpoints `GET /v1/networks/{net}/datasets/{dataset}/missing/index` and
`.../missing?from=1&to=55` serve the stored snapshot. Cell queries support
`validator`, `phase`, `class`, `reason`, `limit` and a snapshot/filter-bound cursor.
GET never builds an index. Source metadata/progress/diagnostics, verified journal
snapshot or header participation changes invalidate it (409); explicitly rebuild.
A failed rebuild preserves the prior projection. Each range permits at most 1024
indices, one million source events/journal records and 100000 cells; overflow is
refused rather than truncated. Evidence previews retain at most 32 event pointers
and disclose the total count. Blank positions on a filtered cursor page do not
mean missing votes. Last-head uncertainty remains visible when its child has not
been captured. This projection does not import live observation RPC or implement
follow mode or closed re-execution.


## Native node observation captures

Import a bounded read-only native RPC range, or a saved capture:

```sh
wbft-analyzer ingest observe --db "$DSN" --name node-observation-1 --rpc http://127.0.0.1:8545 --from 1 --to 56
wbft-analyzer ingest observe --db "$DSN" --name archived-observation-1 --archive capture.json
```

`wbft-analyzer-observe/1` archives contain `from`, `to` and `replies`, each with
`method`, string `params` and a JSON-RPC `response` envelope. Native node identity,
participation and summary requests are required; per-method error/null responses
remain unavailable. Live collection also requests configuration at each full
height and a header copy for every recorded non-gap hash. The node page exposes
request availability and parameters, node role/version/profile/rules metadata,
full-height participation claims and reported versus recomputed validator totals.
Configuration at one archived height does not establish the entire range.

Live collection also retains `wbft_roundChanges(from, to)` and compares its
ordered claims with the round changes computed from participation records.
The node page keeps matching, conflicting, unavailable and uncaptured claims
distinct, with links to both original requests. An available empty result is
zero recorded claims; an unavailable response is not zero. Older archives
without this request remain readable as uncaptured. Collect a new capture to add
the missing RPC response; reindexing cannot create it. A conflicting available
claim prevents follow from advancing its cursor for that batch.

Collections are not atomic node snapshots. Captured participation records are
aggregated with the pinned public WBFT definition; mismatched fields remain
visible. `source=local`, `source=header` and gap records stay distinct. Header-only
records cannot claim local message arrivals. None of these records establishes
complete native event coverage or send absence, including node sign-floor
metadata. These RPC claims do not replace canonical header facts. Explicit structural
binding to independently imported canonical headers is described below.

Migration 13 keeps observations separate from event/journal datasets. Imports
are atomic and immutable; retrying a complete identical source skips it, while
changing its content or network under the same name is refused. Node URLs, local
file paths, arbitrary properties, RPC error messages and aggregate signature
bytes are not persisted. Hashes bind the supplied capture/envelope representation;
live envelopes are reconstructed from the client result/error and are not claimed
to be original network packet bytes.

`GET /v1/networks/{net}/datasets/{dataset}/observations` returns node metadata,
request provenance and both summaries. `/observations/participation?from=1&to=56`
returns source-linked rows with bounded, capture/range-bound cursors; full heights
are decimal strings and may exceed uint64. `/observations/calls/{ordinal}` returns
one normalized request/result. Every participation range must return exactly one
record per requested height, including explicit gaps. Queries cannot exceed the
captured range or cross network/dataset scopes. Limits are 1024 heights, 4096 calls
and 32 MiB of response envelopes per collection. Duplicate JSON keys, duplicate
requests, malformed identities and delay aggregates outside int64 are refused.
Live follow, canonical/header comparison and actual takeover sign-floor acceptance
remain separate work.


Enabled-behavior metadata retains the node-reported sources `profile`, `app`
and `chain`. Unknown source labels are refused. These labels record node claims
and do not independently prove historical rule execution.

## Canonical observation bindings

After importing independent headers (including the preceding parent and following
carrier when available), explicitly build structural metadata bindings:

```sh
wbft-analyzer reindex observations --db "$DSN" --dataset "$OBSERVATIONS"
```

Migration 14 links full decimal RPC heights to unique canonical facts without
using their low64 indices as identity. The projection compares captured node
heads, node copies and participation records with canonical hash/parent/child,
governing validator ordering, proposer policy, rounds and seal indices. Missing
headers, source gaps and absent child proof stay unknown; conflicting hashes,
rounds or validator indices remain different. A supplied null seal in an
available copy means no seal of that phase, while an unavailable reply means the
copy is unknown. Own-copy round never supplies a missing network decision round.
Matched means structural metadata consistency, not aggregate signature verification.

Only structurally matched copies enter the explicitly scoped header overlay,
marked `rpc_observation_structural`. Source or canonical dependency changes stale
the projection and its copy consumers (409), including header views and missing
classification. Explicit rebuild replaces only this projection's own copies;
failed rebuilds preserve the previous index, rows and copies atomically. GETs do
not reindex. Captured source claims remain immutable and visible in their own API.

`.../observations/headers/index` returns stored scope/counts and independent
canonical validator totals. `.../observations/headers?from=1&to=56` supports
`kind=head|copy|participation`, `status=matched|different|unknown`, `limit` and
snapshot/filter-bound cursors. Head claims and replies without a positioned full
height remain visible independently of range filtering. Each detail retains
request/result-row pointers, canonical full number and index, parent/child proof,
recorded/expected fields and their required/optional status. The node page opens
an exact canonical index and optional bound node copy in the header view.

Canonical proposer opportunities count rounds through the child-proved decision.
RPC summaries can additionally count higher rounds entered by a particular node;
this definition difference stays visible. Canonical expectations include every
resolvable requested non-gap height, even when the RPC row disagrees, so the
comparison never hides discrepancies by excluding them from the denominator.
Local delay/evidence counters cannot be independently reconstructed from headers.
Bindings are bounded to 4096 rows and 6144 canonical dependencies; overflow is
refused. These bindings remain metadata analysis and do not establish complete
event capture or historical send absence.

## Native follow

Recorded journal proposer-policy profiles control effective configuration:
`checked_v1` supplies RoundRobin when the base policy is omitted and rejects
unsupported explicit policies. An absent profile keeps legacy parsing, and an
unknown profile is refused. Original configuration bytes and hashes stay intact.
For header imports, `ingest range --proposer-policy-profile checked_v1` explicitly
declares this derivation; the default remains legacy. Live follow binds the
node's `checked_proposer_policy` declaration with source `profile` and refuses a
changed declaration before committing another batch. These declarations identify
configuration behavior; they do not establish execution or network acceptance.
Legacy reconstruction inputs retain their original policy checks and identities.

`follow` continuously captures bounded header ranges and native WBFT participation.
Each source has a separate durable cursor. RPC outages, participation gaps and a
changing summary retain the cursor for retry. Network, node, configuration and
parent-hash conflicts stop that source. Full recorded heights stay distinct from
canonical uint64 indices; no height or round is converted through floating point.

```sh
wbft-analyzer follow --db "$WBFT_ANALYZER_DB" --config genesis.json \
  --name local-follow --from 1 --rpc http://127.0.0.1:8545 --node validator-a \
  --rpc http://127.0.0.1:8546 --node validator-b --poll 5s
```

Repeat the same name, ordered source labels, start index and configuration to
resume. Endpoints may change; their native identities must match. URLs are never
stored. The default runs until SIGINT/SIGTERM; `--duration 1m` bounds a check.
This mode requires native observation RPCs and a non-genesis start index. It
does not infer participation from a legacy endpoint or invent expired records.

A batch advances only after its header dataset and immutable normalized native
observation dataset are complete and their hashes/height coverage agree. A crash
before cursor commit can retry without skipping heights. Committed companions
cannot be deleted while a cursor references them. Payload bytes are not stored.

The follow screen shows each source's stored position, last commit, retry issue
and latest 100 committed batches. `GET /v1/networks/{net}/datasets/{dataset}/follow`
returns the same state. Stored importing status is not a process-liveness proof,
and native RPC claims do not prove event capture or message-delivery completeness.

The screen requests `GET /v1/networks/{net}/datasets?kind=follow`, so automatic
refreshes do not load every historical header and observation child dataset.
Dataset lists also accept `run`, `range`, `reports`, `messages`, `observations`,
`runtime` and `governance`, and several kinds separated by commas
(`kind=run,messages`). Every screen asks for the kinds it shows; only the
datasets screen, which manages them all, reads every kind. Omitting the
filter lists every kind; empty, repeated (`kind=a&kind=b`), unknown kinds
and unrecognized query parameters are rejected.

Dataset lists leave out the child datasets of follows (the header and
observation captures their batches reference, two per committed batch) and
summarize them in `follows`: for each follow, the number of its children of the
kinds asked for, the count by kind, and the first and last index of their
batches. `follow=ID` lists that follow's children instead, with its summary, in
batch order and 100 per page (`limit` 1..1000): `from=INDEX` starts at the batch
that holds the index, and `cursor` takes the `next` of the previous page, which
is null on the last one. The headers, nodes and datasets screens show each follow
once and page its children when it is opened.

The 72-hour acceptance run with a node restart and RPC interruption remains a
separate runtime check; short regression tests do not complete that requirement.


### Log reconstruction and observable core comparison

Before reconstructing inputs from logs and wire captures, inspect a fixed
source bundle without a database or network connection:

```sh
wbft-analyzer reconstruct --manifest sources.json --from 100 --to 150
```

The manifest has format `wbft-reconstruction-input/1`, the recording `node`
address, `network` (`chain_id` and `genesis_hash`), and a required `log` object.
Optional `frames`, `runtime`, and `chain` objects add recorded received wire
bytes, runtime startup observations, and a parent-linked RLP block chain. Each
object contains a local `path` and its pinned `sha256`. Relative paths resolve
beside the manifest. For ordinary files the checksum covers all bytes; for
`frames` it is the existing `ingest messages` input fingerprint, covering the
sorted file names, lengths and hashes, including payload objects. A native
journal from another node cannot substitute for this node's received frames.

The JSON assessment includes every requested active height, even when no
source record names it. Heights remain full decimal integers and a request
contains at most 10,000 heights. Original file/line/run/sequence coordinates
are retained as bounded examples with full source counts; block-chain
coordinates are explicit block indices. Payloads, arbitrary log fields and
local paths are excluded. Changed bytes, invalid frame payload hashes,
conflicting node identities, duplicate manifest keys and invalid chain structure
are refused before any assessment is emitted.

The log profile digest and log/frame/runtime normalizer versions identify the
projection rules. Genesis and parent-link checks establish the supplied chain's
structure, not independently verified finality or every consensus seal. Equal
node addresses, heights or nearby times never associate independent process
runs; that association remains explicitly unbound.

This command reports `phase: source_readiness` and `core_executed: false`.
Without received-message or timer sources a height is `not_possible`, including
Info-only logs. Trace timer rows and decoded frames can make it `partial`,
with processing order, application answers, proposal requests, head delivery
and validator context explicitly unbound. Startup snapshots remain candidates
at their recorded height; they are not projected across later heights.
This stage does not emit `complete`, reconstruct core inputs or produce a
cross-implementation output comparison. Exit 0 means the assessment was
written, not that a core replay completed. The closed-journal command below
continues to require its original recorded inputs.

#### Closed processing capture execution

Add `--execute` to compare a closed processing-boundary capture with the
linked WBFT core. The manifest must also bind `genesis` and
`input_observations` files, and each selected processing instance must have
an explicit same-execution scope. Source version, signed own-content anchors,
continuous input order, received content, timer arms, configuration and exact
recorded application answers are checked before a height can be `complete`.
Missing or ambiguous evidence stops that instance and retains `partial` or
`not_possible`. An Info-only source remains `not_possible`.

The comparison model `wbft-observable-state-actions/1` covers the full
observable state context, own unsigned broadcast contents, timer arm views
and durations, and accepted sealed-header handovers. Differences are
cross-implementation candidates, not specification verdicts. Signatures,
packet delivery and application block import are outside this model. Source
processing-boundary clocks are not wire arrival clocks; derived timer
generations and reconstructed ordinals are not native journal identities.

To retain a closed result, first import the same log into a completed log
dataset, then supply `--execute --db DSN --dataset ID --input LOG_ID`.
Storage checks the network, node, profile and exact log fingerprint. Saving
is atomic and the same result reuses its existing ID. Local paths and payload
bytes are excluded. The reconstruction view shows completeness, original
coordinates, state/action comparisons, candidate differences and bounded
step playback. Reduced-motion preferences disable transition effects.

Below `/v1/networks/{net}/datasets/{dataset}`, read the latest 100 summaries
at `/reconstruction`, one result at `/reconstruction/{reconstruction}`, and
immutable comparison pages at `/reconstruction/{reconstruction}/steps`.
Pages accept `after` (a storage position), `limit` (1..100), full decimal
`height`, exact log `run`, and `different=true` filters. Result summaries
retain height assessments but omit step arrays; pages contain the steps.
Original source sequence, reconstructed input ordinal and page position stay
separate. Native journal replay continues to use the command below.

#### Processing-source witnesses

The same command also projects `wbft-processing-witnesses/1` metadata. Optional
`processing_scopes` explicitly declare which log run and frame run were
recorded in one execution, within a fixed interval:

```json
{
  "processing_scopes": [{
    "log_run": "log:1",
    "frame_run": "capture-1",
    "from_t": "2000-01-01T00:00:00Z",
    "to_t": "2000-01-01T00:01:00Z"
  }]
}
```

This is an operator declaration, not an inferred process identity. At least two
**distinct** signed own-message contents must appear in both the declared log
run and outgoing frame run before it is `declared_content_anchored`. Repeated
writes of the same bytes count once. The output retains full anchor counts and
up to 16 example source pairs. Up to 100 scopes, each at most 24 hours, are
accepted. Unknown runs, repeated log-run declarations and malformed intervals
are refused. The combined selected handler, proposal-request, logged-payload and frame sources
are bounded to 100,000 records; excess input is refused rather than truncated.

For each processing log, the command searches by message kind, full-width view,
recovered signer and any explicitly logged digest. Received frames need a
recorded peer; self-delivery uses the original signed payload log instead.
Candidates must precede the handler, inside the declared interval. Equal wall
timestamps do not establish processing order. A unique candidate in an
anchored declaration can be `linked`; multiple candidates are `ambiguous`,
including repeated frames containing identical bytes. Missing sources, unknown
scope, incomplete capture, inconsistent context and reused physical evidence
remain explicit. Candidate counts are exact, with up to four examples; reuse
counts cover the selected handler range. Proposer-derived handler views remain
marked as inferred. ECDSA recovery does not validate validator membership, BLS
seals or every consensus rule. Unfilled sender context cannot override the
recovered signing identity and recording node; contradictory identities are
refused.

`success_witness` requires an explicit accepted-proposal log after a uniquely
linked PRE-PREPARE, in the same engine/view and declared interval, with no
intervening message, proposal-request or timeout handler, engine/view boundary
or proposal failure. Missing error
logs never supply success. Duplicate acceptance records remain ambiguous;
acceptance without a unique source remains `unbound_acceptance`.

`proposal_requests` retains each selected builder-request log and its original
view and coordinates. A `linked_proposal_source` requires one explicitly logged,
signed own PRE-PREPARE after that round-zero request and a uniquely linked next
message handler in the declared scope. Duplicate payloads, conflicting context,
equal wall times and intervening input or engine/view boundaries prevent the
binding. Only closed source coordinates, hashes and the recorded peer appear
in `body_source`; the proposal bytes remain local. Requests with no such body
remain `body_unavailable`. A canonical block or another proposer's message does
not supply an unsent builder request. Request logs without a height are counted
in `unlocated_proposal_requests`. These witnesses keep `core_input_ready: false`
and do not establish a complete core input stream or execute the core.

These are conditional source links, **not completed core inputs**. Every
`core_input_ready` remains false. Complete input delivery, replay/backlog
identity, timer ordering, all application answers and the core comparison are
still unresolved. The height classifications and `core_executed: false` above
continue to apply.

### Closed core replay

Retain a journal with `ingest messages --inputs-dir DIR`, then run:

```sh
wbft-analyzer reexec --db DSN --dataset ID --input JOURNAL_ID \
  --chain chain.rlp --from 1 --to 10
```

The command snapshots verified journal and canonical chain objects and runs
WBFT's `conformance/stepdriver.RunTrace` in a bounded child. `--helper FILE`
selects a versioned `wbft-replay/1` executable; the default is the linked core.
The advertised version is checked against the executable's Go build metadata,
and its SHA256 is retained. The checked dependency pin binds its exact module
version and checksum to the full origin commit; short-prefix guesses are not
used. Different or unknown versions are regression
comparisons. Inputs and the helper file are reverified after execution.

Active height means the recorded application head plus one. Completeness
requires contiguous steps from a recorded engine start, readable journal
records, the preceding/current/following canonical headers, and a unique
received-frame capture reference for peer messages. Legacy inline inputs need
a unique content/time witness. Asynchronously sampled legacy timestamps
or duplicate witnesses remain partial; peer identity and cross-node clock
alignment are not inferred. A gap or a configuration change within the same writer prevents
reproduction. New writers load their own recorded options. This does not reconstruct a missing input from its inline step.

A run reports output digest matches, `output_diverged`, validator-set-only
`env_mismatch`, or `not_comparable`. Arbitrary helper errors and payloads are
not persisted. `reproduced` requires matching verified versions and every
requested height complete; a digest match alone is insufficient. The child reports actual exhausted recorded application answers as
`env_exhausted`; other errors remain `replay_error`. It never infers exhaustion
from arbitrary error text.

For a middle-height selection, replay still executes the retained prefix from
its recorded engine start. The `warmup` summary reports this policy, original
source bounds, separate counts and the first prefix issue. A prefix output or
validator-set mismatch prevents reproduction even when every selected output
matches. Incomplete prefix evidence remains partial; an application failure
before the selected range retains its verified original position separately.
These counts do not inflate selected-step totals. The screen can open that
original prefix record. Older stored results without this optional metadata
remain explicitly unverified for prefix handling.

When a recorded engine start is missing, `--warmup-heights` defaults to 2
preceding active heights; set 0 to disable or choose at most 10000. The official
helper must advertise `bounded_warmup_v1`. The first retained step must reach
exactly the requested prefix floor. Missing bytes, inconsistent recorded head
identity, journal gaps and unavailable application answers are not repaired.
The bounded state starts from the recorded head and validator set, with unknown
prior backlog, view and timer state. Steps remain `approximate` until an actual
recorded engine start restores exact state. Matching approximate outputs cannot
establish reproduction; differences are `warmup_suspect`, counted separately
from exact mismatches. The original missing-start completeness issue is retained.
Prefix counts, approximate differences and original source pointers remain
separate from selected-step counts. Older helpers are refused for this mode.

Application answers default to their original source step. Explicit
`--answer-scope context` permits another recorded step only within the same
writer, engine, full head and validator context and call kind/argument key.
The official helper must advertise `context_answers_v1`. Every reported source
is checked against retained metadata and consumed once. Stored steps retain the
original file, ordinal and one-based call position without response values.
Conflicting or unrecorded answers stop execution; structured issues distinguish
`env_ambiguous`, `env_source_mismatch`, `head_mismatch` and `answer_limit`.
Context lookup always reports `counterfactual`, even with original inputs and
matching outputs. It does not reconstruct unrecorded application execution or
the reactions of other nodes. Missing-input omission is a separate policy.

The linked `reexec-helper` advertises `input_schedule_v1` and delegates
`input_schedule` requests to the pinned WBFT replay driver. An explicit context
answer scope and a complete recorded start are required. Missing-input omission
and bounded warmup cannot be combined with scheduling. The driver supports
external-input drop, delay, and receipt-proven swap; original source coordinates,
execution positions, and suppression reasons are returned separately. Completed
experiments remain counterfactual even when all output digests match. Recorded
receipt clocks and source files are preserved. Timer-policy rescheduling and
other-node reactions are separate requirements.

Use `reexec --input-schedule /private/change.json --answer-scope context
--warmup-heights 0` for a stored experiment. Schedule coordinates are decimal
strings to preserve full uint64 values in browsers:

```json
{"action":"drop","writer_run":"synthetic-writer","engine_run":"1","step":"8"}
```

`delay` and `swap` also require `other_step`. The operator's private replay
source configuration must set both `allow_context` and `allow_schedule` to true
before HTTP jobs can request a schedule. The allowed policy is included in the
source fingerprint. Schedule jobs use original-input mode, context answers and
zero warmup; missing-input omission cannot be combined with them. Exact schedule
identity is checked when linking a durable job to its stored result.

The result screen compares recorded and experiment order, preserves original
source links, and shows suppression reasons. Pages and the first difference use
verified execution positions; recorded receipt clocks and source positions stay
unchanged. When application provenance cannot be verified against the execution
slot's full recorded context, comparison stops rather than accepting a response
from a different head or validator context. Timer-policy rescheduling, proven
open-loop validity boundaries and scenario fitting remain separate acceptance
requirements.

Bounds: 10000 active canonical heights, 100000 steps, one million journal
records, a 256 MiB chain file, 64 KiB protocol lines, 64 MiB helper output and
a 5 minute default deadline (`--timeout`, up to 30 minutes). Chain indices must
fit uint64; full recorded numeric strings are never truncated. Raw chain and
journal objects remain in the private input directory and require separate
backup. Migration 17 stores replay summaries and metadata-only steps outside
canonical network facts. Finished runs are immutable.

Read the latest 100 runs at `/networks/{net}/datasets/{dataset}/reexec`, one
summary at `/reexec/{reexec}`, and bounded execution-ordinal pages at
`/reexec/{reexec}/steps?after=0&limit=500&class=match&height=1` (paths below the
same network/dataset prefix). Structured helper failures identify their original writer, engine and step.
Recorded input gaps and exhausted application answers retain that exact source
position; generic failures remain not comparable. Older helpers without
structured positions retain a run-level issue without an inferred step.

The core replay screen shows versions,
completeness, an execution-order difference strip, the first difference and the
exact original journal record. HTTP reads do not execute a replay. Start a
run with the local command or enable the bounded job worker below.

Operators can start `serve --reexec-sources /private/sources.json`. This is
a private regular JSON file (0600, at most 64 KiB) containing 1–16 entries:

```json
[{"id":"retained-node","dataset":1,"input":"journal-node",
  "chain":"chain.rlp","timeout":"5m","allow_loss":false,"allow_context":false}]
```

Paths are resolved relative to this file. An optional `helper` selects an
operator-owned executable; otherwise the linked core helper is used.
The configuration binds retained input, node, chain and helper fingerprints,
deadline and allowed modes. A changed source fails closed. Each HTTP execution
uses a verified private executable snapshot; clients cannot choose paths,
commands or arguments. `allow_loss` explicitly permits the separately labelled
counterfactual input-loss mode. Independent `allow_context` permits context
application lookup. Neither permits original reproduction claims.

Under `/v1/networks/{net}/datasets/{dataset}`, `GET /reexec-sources` lists
enabled source IDs, allowed input modes and `answer_scopes`. Optional
`answer_scope` defaults to `step`; `context` requires operator permission and
forces the linked result to be counterfactual. Migration 21 persists this policy
and checks result links against it. `POST /reexec-jobs` accepts `source_id`, decimal-string
`from_height` and `to_height`, and `mode` (`closed` by default). The strict
request limit is 4 KiB. Heights fit uint64, and the inclusive range is at most
10000 heights. Optional integer `warmup_heights` defaults to 2, accepts 0 to
disable, and is bounded to 10000. Migration 20 durably stores the chosen depth
and the separate `warmup_suspect` step class. The existing bearer token, loopback and same-origin JSON checks
apply. The response is 202 with a durable job ID. `GET /reexec-jobs` lists the
latest 100 jobs, and `GET /reexec-jobs/{job}` returns one scoped job.

Migration 19 stores this queue. At most 32 jobs may be queued or running across
the database/schema, and one worker owns a dedicated database lease. Execution
uses the same stored runner as the CLI and links its result ID. Queue success
means execution finished; the linked result independently reports version,
completeness and reproduction. On restart, queued jobs remain queued; interrupted
running jobs fail with `worker_interrupted`, unless their linked result had
already finished. They are never silently rerun. A clean worker stop records
`cancelled` for its active job. Stored summaries and raw retained inputs need
their usual separate backups; the source configuration is also operator-managed.

The core replay screen queues registered sources, updates active job status
every two seconds, and opens the linked result and original-record evidence.

A missing referenced received frame fails closed with `input_gap`. The explicit
`--omit-missing-captures` option instead runs a counterfactual loss experiment:
it omits that input, compares the actual empty output at the original step,
and continues with recorded application answers. Invalid or ambiguous capture
references are still refused. Migration 18 accepts the separate
`counterfactual` status, and the screen labels omitted inputs and this mode.
Even matching outputs and versions cannot turn this experiment into original
reproduction. Full closed replay
acceptance still requires the complete simulation/restart bundle,
cross-architecture comparisons and the remaining received-message mutation
criteria. Visual event playback is separate from core execution.


### Recorded event evidence for a replay step

Select a journal source in the core replay screen and choose its original
completed event dataset. The read-only `/reexec/{reexec}/events` endpoint takes
`ordinal` and `event_dataset`. It checks the retained input fingerprint, original
journal coordinates, message outcome and clock association, and explicit writer,
engine and step identity in one database snapshot. A copied competing event
input, unavailable source, incomplete association or absent engine identity
remains unavailable. At most 1000 original events are returned; excess sources
are refused rather than truncated. Each link opens the exact original event and
its visual playback position. Event association does not change stored replay
classifications or establish core reproduction.

### Dataset deletion and retained input ownership

New retained inputs use a private namespace for each dataset under the chosen
`--inputs-dir`. Equal SHA objects in another dataset remain independent. Chain
objects retained for replay use the same namespace. Namespace ownership is bound
to the database, schema and server endpoint; a restored database cannot delete
its source database's bytes.

The datasets screen shows input ownership. Confirm the exact dataset name to
delete its records, replay results and owned input objects. Active imports or
replays and referenced follow captures block deletion. Queued replay jobs are
cancelled. Canonical network header facts and the original external source files
are preserved. There is no automatic retention timer.

`dataset delete --db DSN --network N --dataset N --confirm-name NAME` uses the
same operation as `DELETE /v1/networks/{net}/datasets/{dataset}` with JSON
`{"confirm_name":"NAME"}`. Deletion intent is committed before file cleanup;
interrupted cleanup remains `deleting` and retries with the same name. The
`dataset deletion` command and `/deletion` endpoint retain the completed result.
A follow dataset with child datasets (the header and observation captures of
its batches) is not deleted alone, which would leave them behind:
`--with-children` (`"with_children": true`) deletes it with them. Each child is
fenced and checked as a dataset deleted alone. The children go by batches of
1,000: one transaction takes the locks of a batch, commits its deletion intents
(the follow's with the first batch) and releases the locks at commit. Then,
holding the follow's lock, the owned files are cleaned and the rows removed in
transactions of at most 1,000 children, the follow's last. A follow with at most
1,000 children that cannot be deleted is refused with nothing recorded. With
more, a later batch refused because a child is in use (an import, a replay or an
input adoption) or has inputs to adopt leaves the follow and the earlier batches
marked for deletion: imports and replays of them are refused as being deleted,
and they keep their rows and files until the deletion is run again with
`--with-children`, which resumes where it stopped. A child that another follow
references refuses the deletion before any batch.
A report's dataset takes its trend points with it, so after a deletion the
network's alert rules are evaluated again, as after a report load: a rule whose
state changes has its webhook told. `dataset delete` takes `--webhook-allow` as
`serve` does and prints the state changes on stderr.
Only validated objects in the owned namespace are removed. Arbitrary files,
symlinks and changed ownership refuse cleanup. An empty ownership marker remains
for retry verification; it contains no journal or chain bytes.

A database dump contains metadata and references; retained input objects need
their own filesystem backup. Adoption requires the source objects to remain
available.

Older shared inputs and inputs restored from another database must first be
copied and verified with `dataset adopt-inputs --db DSN --network N --dataset N
--inputs-dir /private/inputs`. References change atomically after all source
objects verify; the original shared or source-database objects are preserved.
Interrupted adoption retains its candidate namespace and resumes with the same
root. Other imports and deletion wait for adoption to finish. Paths and ownership
identities are not exposed by the API.


### Declared legacy execution scopes

A run manifest may add `legacy_associations` entries binding an original legacy
log input and native event input by their exact SHA256 fingerprints, the legacy
logger's own `address`, and explicit `from_t`/`to_t` bounds (at most 24 hours).
Reindexing a journal with this event companion still requires the existing
native stepped outcome and clock proof. Legacy records are selected only inside
the declared scope after logger identity and at least two unique matching head
number/hash witnesses corroborate it. Conflicting or repeated head witnesses,
changed inputs, copied declarations and insufficient evidence refuse reindexing.

The separate `declared_head_anchors` grade is visible in the index and legacy
source pointers. This corroborates an operator declaration; it is not native
step identity or wire receipt proof. Original input/run namespaces are preserved,
and excluded message observations remain source-linked diagnostics. All head
witnesses are checked; the index previews at most 16 original head pointers per
scope. Legacy message tuples remain weak `key` evidence. Native-to-log values
measure propagation to processing, while log broadcasts paired with journal
receipts use `broadcast_to_receipt`; neither is promoted to link latency. A
missing or incompatible clock model retains raw trends only.

Legacy extra-seal processing entries can supply weak `key` receive evidence for PREPARE and COMMIT. Their recorded processing time is not transport arrival time. Repeated copies remain ambiguous; native extra-seal entries are not counted again alongside message outcomes.

When a received wire observation is unavailable, a unique associated native processing event may supply `node` evidence. Its processing timestamp and original source pointer are retained; the metric becomes `propagation_processing`, and it is excluded from wire-link latency. Missing or repeated processing observations remain unavailable or ambiguous.


New live journal steps retain measured entry monotonic and wall stamps separately
from recorded completion stamps. Original source metadata and replay evidence
preserve both; measured entry zero is retained. Older journals and reconstructed
WAL steps keep entry unknown. Message normalization version 5 binds this metadata
projection into new dataset fingerprints. These stamps do not establish timer
policy replay on their own; changed-duration expiry regeneration remains pending.


Measured timer journal records are available in the message metadata view and
original source panels. Operation sequence, timestamp, arm cause, full view,
generation, deadline and cancellation kinds remain exact decimal strings.
A timer operation is local scheduler evidence, not a wire message. Missing arm
context stays explicit; lifecycle/restoration coordinates do not invent a
source core output. The timeout context is identified by its SHA256; payload
bytes are retained only in the original source. Legacy journals do not acquire
guessed operation times. Projection version 6 invalidates older normalization
fingerprints without changing retained source files.

### Timer policy experiments

`whatif` executes a bounded counterfactual policy against a complete retained
journal and its recorded chain. It verifies original core outputs and measured
timer operations before regenerating expiries and internal inputs. Undeclared
or incomplete timing evidence, WAL timing, and unrecorded application or signing
answers are refused. Generated inputs have execution coordinates and nullable
source references; they never acquire an invented original ordinal.

```sh
wbft-analyzer whatif --db "$WBFT_ANALYZER_DB" --dataset 1 --input journal \
  --chain ./chain.rlp --timer-policy ./timer-policy.json
```

Policy values are exact decimal strings. Omitted fields preserve the source
configuration; duplicate fields, numeric values, zero request timeouts and
values outside the duration range are rejected.

```json
{"request_timeout_seconds":"2"}
```

To enable HTTP jobs, register retained inputs with `--reexec-sources`. A timer
source must explicitly set both `allow_timer` and `allow_context`. The worker
pins source, chain and helper hashes and snapshots the helper executable before
running it. External helpers must declare `timed_inputs_v1`, `timed_state_v1`
`timed_actions_v1` and `context_answers_v1`, and identify the exact known core version.

```json
[{"id":"local-node","dataset":1,"input":"journal","chain":"./chain.rlp",
  "allow_context":true,"allow_timer":true,"timeout":"5m"}]
```

The **timer experiments** page submits a policy, follows durable job status and
opens the linked result. Read routes are dataset-scoped `/whatif`,
`/whatif/{id}`, `/whatif/{id}/results`, and `/whatif-jobs`; POST `/whatif`
returns a job. Replay and timer jobs share a queue bound and one worker owner.
Interrupted running jobs become failed; already stored execution rows remain
partial. Completed jobs retain their finite source horizon and pending work.

Ordered output fingerprints distinguish timer changes from network output
intents. The detail view shows executed outputs and original slot outputs
separately, exact recorded signing inputs and producer output numbers,
application-question positions, and generated/failure parent outputs. Network
byte fingerprints are available only for recorded signing results or core relay
bytes; unsigned requests remain explicit. Eligible recipients describe validator
membership intent, not transmission or arrival. Historical rows without action
evidence retain nullable arrays and an unavailable comparison. The consumer
checks original fingerprints, signing bytes and question references against the
retained source, rejects repeated source/signing evidence, and requires all
original external and suppressed internal slots before accepting source-horizon
completion. Original timeout inputs are independently identified, listed as
replaced, and never assigned to a generated expiry.

Experiments hold recorded external slots fixed, assign zero processing cost to
generated inputs, and reuse only recorded signing results and application
answers. Every result remains counterfactual. Changed-output delivery and other
nodes' reactions are not reconstructed; completion cannot establish a network
future. Canonical facts, source-ordinal replay rows and experiment execution
rows remain separate. Seed fitting, network simulation and round distributions
require separate validation.

`dump-check.sh` includes a complete synthetic timer journal, non-empty stored
experiment results and exact original-record lookup. Its retained timer inputs
remain alongside the database dump. A restored database must adopt retained
objects into its own namespace before modifying or deleting them.

### Original network links and experiment influence

Timer experiments retain separate original-output network bindings and
execution-ordered network/commit effects. Bindings compare verified original
producer fingerprints with complete retained frame bytes, direction, peer,
code, writer and send cause. Repeated producers or writes stay ambiguous;
missing receivers, failed writes and unknown clocks never become arrivals.
The original receive interval uses only the declared shared-host or bounded
NTP clock scope. Every selected input hash and clock declaration is retained.

The detail view shows each effect and its exact original send/receive pointers.
A generated or relocated output can reuse recorded signing bytes without
reusing their arrival time. Commit delivery through the application remains
explicitly unproved. Original deletion effects are added only after full source
completion, in the same transaction as finalization; interrupted runs cannot
acquire a fabricated deleted suffix. Execution rows and derived effects are
also persisted atomically. Recovery reconciles counts from preserved rows.

`network-bindings` and `network-effects` below a dataset-scoped `whatif/{id}`
provide bounded cursor pages. The summary separates the first unproved executed
output from an observed receive for a removed original intent. New bytes never
inherit an old latency. Hatched rows mark unproved model regions; bounded
original-receive regions use exact nanosecond original entry stamps and declared
clock uncertainty. Generated inputs without a recorded wall stamp remain
unaligned. A source-horizon completion is not proof of other nodes' reactions.
Historical runs without this evidence are explicitly unavailable.

### Network fitting and independent seed experiments

The default fitting model is `declared-runtime`. Use `scenario fit --model
empirical-core`, or set `"model":"empirical-core"` in a registered source,
to explicitly choose a fake application with per-node empirical delays. This
mode keeps the declared runtime assessment separately. It does not claim that
successful measurements prove a physical executor policy.

Frame-only nodes require matching runtime configuration and exact core
lifecycle evidence before substitution with WBFT cores with every improvement
disabled. Substitutes use fresh test keys from genesis with no WAL replay; this
is a model assumption, not an observed signing state. Native nodes retain their
recorded options and verified replay/signing policy. The model records these
choices and source hashes in immutable experiment provenance and labels
substituted nodes on the experiment screen.

Unlabelled node journals with all restart safety flags and only known local
flags retain their exact recorded mask. The metadata derives `compat` without
promoting the node to a complete improved profile. Additional recorded options,
such as `commit_watchdog` and `advance_on_commit_failure`, use
`derived_recorded_node_flags`; the existing safety-only derivation keeps its
original evidence label. Unknown flags are refused even with a declared profile.
This configuration evidence does not establish WAL replay, signing policy,
complete runtime measurements, or independent baseline validation.

Runtime assembly samples measure worker entry to task offer, including assemblies
whose later seal was cancelled. They exclude sealing, delivery, and consensus
acceptance. Import samples require a successful single-block call; batches are
not divided into invented per-block durations. Known native non-success outcomes
and excluded runtime intervals remain visible. Native delay distributions are
conditioned on successful observations. Missing clock, continuous receiver
coverage, settled horizons, configuration, or lifecycle evidence still prevents
execution. A complete fit still requires independent baseline validation.

`scenario fit --db DSN --dataset ID --chain chain.rlp --events-manifest events.json
--origin 2026-01-01T00:00:00Z --from 1 --to 60 --duration 2m --seeds 32`
inspects retained message inputs and canonical headers without migrating the
database. Native journals and captured wire frames retain their original input
hashes and source positions. A model with missing node options, startup policy,
application timing or directed-link coverage stays partial and cannot execute.
An absent receipt is not treated as packet loss without independently verified
receiver coverage and a settled observation horizon. Older engine records that
omit replay configuration do not prove that WAL replay was disabled.

`serve --scenario-sources /private/network-sources.json` registers a private,
owner-readable JSON array of source declarations. Each entry selects an `id`,
`dataset`, `chain`, optional `events_manifest`, RFC3339Nano `origin`, numeric
`from` and `to`, Go duration `duration`, declared `clock`, `skew_ms`, and `seeds`.
Optional receiver `coverage` entries must come from an independently verified
recording interval. Caller-supplied runtime policy cannot replace recorded
engine startup evidence. The server pins declarations and retained chain/event
objects; changing a registered source ID's evidence is refused.

The network experiments screen shows source coverage, queues a bounded outgoing
link cut, and reads durable jobs and seed results. It uses the same execution
worker, database lease and queue limit as core replay. Execution availability is
reported separately from readable source and result metadata. Incomplete models
remain readable. Recovery preserves saved seed prefixes and records interrupted
executions without inventing a completed suffix.

Comparison charts keep one recorded chain separate from baseline and changed
seed groups. Round and block-period ECDFs share axes; elapsed header-time bands
show the seed minimum, lower median and maximum, rather than confidence
intervals. Integer labels remain exact, and partial groups are not pooled into a
complete distribution. Animated chart reveals respect reduced-motion settings.
Fitting completeness, completed simulation, baseline round agreement and the
unconfigured timing acceptance threshold remain separate evidence. This feature
does not establish a complete fit of a physical mixed-node capture.

Fitting selects application samples and link pairs in the registered height
range after pairing the whole immutable source. Only records whose full heights
prove that they are outside the range are excluded; unknown heights and
ambiguous candidate views remain unproved. Source coverage reports the excluded
and unresolved counts. Lifecycle evidence and original retained bytes are
preserved, and scope counts are part of the immutable model identity.

A fitting interpretation change requires a new registered source ID; existing
source bindings and stored experiment results are never silently rewritten.

Network fitting preserves recorded chain-rule activation heights and the
allowed future block time in the official simulator, including warm-up and
node restarts. These chain settings apply to every node and survive per-node
timing overrides. Activation heights remain exact decimal strings. Unsupported
parameter transitions still require explicit fitting.

The experiments screen separates recorded settings, modeled settings and
configurations read from each generated seed journal. Source rules digests
and generated configuration digests remain separate: simulator parameters can
make them differ. Seed evidence retains writer and engine identities, segment
counts and nodes without configuration observations. Historical records without
this evidence remain readable without inferring disabled rules. Default
settings preserve historical JSON and execution identities. Register a new
source ID when adopting nondefault settings; existing experiments stay intact.

Network fitting retains candidate membership at each recorded epoch and
verifies the epoch header against canonical proposer and seal inputs. It maps
new candidate identities to deterministic test keys, preserving the original
genesis membership and candidate order. Simulated diligence and validator
selection are recomputed from each run; recorded winners are not forced into
a changed execution. Header-input agreement does not prove execution-state
registration. Key rotation and parameter transitions that cannot be represented
remain unavailable. Source metadata exposes the recorded epoch evidence.

Message normalization retains optional transport I/O endpoints from journals
and R-01 frames as exact nanosecond strings and RFC 3339 wall timestamps. The
message source view shows these separately from the original callback time.
Older records retain absent intervals, measured zero remains known, and wall
clock regressions are not corrected. Invalid or incomplete interval evidence
is refused. The normalization version is part of dataset identity; use a fresh
dataset for a changed interpretation. Existing latency values and pairing rules
remain unchanged; interval presence does not establish corrected latency or
complete transport coverage.


The optional `write_start_to_read_complete` message metric measures recorded
write entry to payload read completion. It includes the write call, excludes
sender queue wait, and remains separate from the `link` callback metric.
Projection retains unmeasured candidates so repeated copies cannot become
unique by dropping their missing clocks. The source position still opens the
original record; projected endpoints retain the original callback stamps.
Message pairing identity advances to version 9.

The latency view and replay timing selector keep these measurements separate.
Only unique valid measured endpoints animate; clock uncertainty, absent timing,
negative observations, and ambiguous copies remain visible without correction.
For network fitting, explicitly select
`scenario fit --wire-metric write_start_to_read_complete`, or set `wire_metric`
on a registered source. The default remains `link`. The selected definition is
included in the model identity and source metadata (fitting version 2); use a
new source ID when changing it. Neither I/O timing nor received messages alone
prove receiver coverage or zero loss. A full baseline still needs runtime and
application inputs and the original independent-seed credibility checks.

Runtime sidecars can be imported separately with `ingest runtime --file FILE
--name NAME --chain-id DECIMAL --genesis HASH`. The network identity is declared
by the operator; the sidecar alone does not prove chain membership. Original
node, writer run, source SHA256, line numbers and exact operation IDs remain
bound together. The runtime calls screen and read-only `/runtime`,
`/runtime/calls`, and `/runtime/calls/{call}` endpoints retain known return paths
and missing evidence. Call pages contain at most 100 intervals. Configuration
scalars and times remain decimal strings. Complete capture evidence is separate
from a complete execution model, remote delivery, or application request
completion; runtime sidecars do not become native consensus events.

Scenario fitting accepts `--runtime-manifest FILE`, or `runtime_manifest` on
an operator-registered source. The manifest format is
`wbft-analyzer-runtime-manifest/1`, with the declared network and inputs containing
`id`, `node`, `path`, and `sha256`. Original sidecar bytes are retained as immutable
SHA256 objects. Worker reload uses those retained objects; changing external
files does not rewrite a registered source. Runtime IDs and hashes are part of
fitting provenance. Register a new source identity for changed inputs.

Each runtime binding retains the exact startup line, writer run, configuration
comparison, and observed call count. Startup scalars are checked at their
recorded full height against chain configuration. This establishes neither
chain membership nor native engine options, sign-floor/WAL state, remote delivery,
or application request completion. Later configuration remains unproved when
transition or upgrade counts are present. These execution models remain partial;
observed worker return intervals never become successful proposal timing samples.

Task-stage normalization preserves exact task tokens and all recorded
sealing stages. The source panel separates worker return, task transfer, Seal
return, actual request post, result handover and cancellation. Intervals use
unique original local monotonic boundaries; duplicate or incomplete candidates
never select a preferred record, and reversed clocks are not corrected. Selecting
a call brings its source panel into view and moves keyboard focus; reduced-motion
preferences disable smooth scrolling. Older stored captures without task stages
remain unavailable for asynchronous completion. Reingest under a new dataset
name for the new metadata. Fitting provenance retains task-state counts
without claiming a complete engine, application queue, or delivery model.


Runtime normalization preserves concrete core instances, their exact
startup parent, creation point and every lifecycle stage candidate. Runtime
summary and fitting provenance retain core-state counts. Selecting
either the exact start or stop parent exposes the same complete candidate set;
unrelated calls are never joined by nearby time or height. The bounded API
refuses oversized sets without choosing a subset. Stage parents, IDs and
nanoseconds remain decimal strings. Older stored captures have unknown lifecycle
evidence; import a new dataset name to retain the new metadata. A recorded
startup or shutdown does not prove current process liveness, native options,
input processing, application queues or receiver coverage. Execution models
remain partial until those inputs and semantics are established.


Runtime normalization version 4 retains every historical startup candidate and
all exact per-instance configuration snapshots. The runtime API and source panel
show original engine/parent identities, lines, full heights and scalar settings;
creation, lifecycle and configuration candidates share one response bound.

Fitting provenance version 7 compares every exact snapshot at its own full
recorded height. One mismatch remains visible even when another snapshot passes.
Ambiguous configurations and multiple unbound legacy startup rows never become a
preferred first value or a complete execution model. The single `startup` field
is a historical compatibility field; use `startups` and `configurations` to read
the full history. Later effective settings, native options, input handling,
application queues and receiver coverage remain unproved by these snapshots.

### Declared application execution policies

Event normalization version 9 retains the closed optional
`NODE_START.application_model` declaration through persistence. Network fitting
version 8 includes every startup source, node, writer and line in model
provenance and exposes them in the network experiment source screen. Existing
datasets are preserved; import a new dataset to retain the new metadata.

The supported declaration is the per-node `serial-latest` simulator queue,
`sampled` assembly return and `callbacks_then_done_then_pending` selection,
with an explicit `failed` or `submitted` Done result. Every startup must agree
for that node. Missing, duplicate or conflicting declarations keep fitting
partial. Measured successful durations never supply a queue or executor policy.
Known unsupported failures and cancellations remain separate from successful
timing samples. Physical executors, other application queues, input handling
and receiver coverage still require their own evidence and execution models.


### Scoped transport inputs and empirical parameter evidence

Network fitting version 11 accepts repeated `scenario fit --transport-input ID`
flags, or `transport_inputs` on a registered source. Select at most one message
input for each node when the same traffic has both journal and frame observations.
Unknown IDs, duplicate choices, aliases from the same node and nodes outside the
fitted validator scope are refused. Missing nodes still leave the model partial.
Without a selection, all candidates remain; absent timing never removes a copy.
Selected input IDs, nodes and exact hashes are exposed by the source screen and
bound into model and execution provenance. All other snapshots remain retained,
validated and included in source provenance for configuration and inspection.

Message normalization version 9 retains the optional closed `payload_source`
field. `consumed` identifies observed reader bytes; `provided_reader_snapshot`
is accepted only for a failed outbound write with payload evidence. Such a
snapshot retains the attempted message identity and the write failure. It does
not establish byte consumption, a successful write, receiver coverage or loss.
Older captures retain unknown payload origin; use a fresh dataset to normalize
new metadata. Arbitrary source fields remain excluded from persisted records.

The empirical core model distinguishes static WBFT parameters from contract
execution. Every observed configuration must match the chain scalars and all
other snapshots, declare zero WBFT transitions and retain complete capture
evidence. System contract upgrades are counted separately because this model
uses recorded epoch candidate inputs with a fake application. The source screen
labels the parameter evidence and this substitution explicitly. Nonzero WBFT
transitions, scalar changes, ambiguous snapshots and recording gaps remain
unproved. The independent declared-runtime assessment and its unavailable
evidence remain unchanged.

### Recorded consensus engine lifecycles

Fitting version 12 distinguishes process starts from consensus engine instances.
Native event history binds each generation to its original writer, source line
and recorded wall time. A complete closed history can drive `engine_stop` and
`engine_start` on the same simulator runner; application imports, transport,
signer and WAL remain alive across a pause. Node shutdown teardown never becomes
a second engine pause or a fabricated node restart. Every generation must carry
its own compatible replay policy.

Missing stops, repeated or skipped generations, unrelated writers, unclosed
history and reversed clocks remain partial. No ambiguous candidate becomes a
preferred first value. The source screen displays all retained engine instances,
shutdown scope, missing evidence and replay policy coordinates. These observed
controls remain part of the empirical fake-application model and its immutable
identity. A complete lifecycle does not establish peer availability, physical
executor equivalence, or baseline round and time credibility.


### Closed observer transport scope

`scenario fit --transport-manifest FILE` and a registered source's
`transport_manifest` retain a closed capture's controller, per-node RPC header
copies and recording certificates as private SHA256 objects. The manifest uses
format `wbft-analyzer-transport-manifest/1`, an `id`, the message `network`, a
`controller` file, a `headers` file array and `windows` entries containing a
message `input` ID and a `certificate` file. Each file has `id`, `node`, `path`
and `sha256`; the controller node is `network`. Paths resolve relative to the
manifest and never appear in the fitted public scope.

The controller format is `wbft-local-takeover-case/1`. Its stopped processes,
normal exit codes, launch identities, independent `captured` cutoff and verified
header range are checked against the original frame streams and chain. Every
node's header hashes must match the retained RLP chain. Recording certificates
use `wbft-transport-recording-window/1` and keep
`delivery_coverage_proven=false`. Exact frame hashes, sequence, source lines,
closed peer sessions, pending operations and native node shutdown/restart gaps
are verified. An engine pause cannot establish a process recording gap.

Version 13 supports this explicit empirical model for shared-host clocks with
zero skew and selected frame inputs. A separate `coverage` override is refused.
Local outbound session intervals become directed simulator partitions; the
simulator still lists all other live nodes as peers and drops in-flight delivery
at a closing boundary. Boundary clock uncertainty is not modeled. These choices,
all retained witness hashes and the finite receiver windows belong to immutable
model provenance. Controller process-state claims are attestations; content
hashes establish source identity, not authenticity or physical network delivery.

Stored sources reload the owned witness objects after external files change.
Dataset adoption, deletion and dump/restore include these objects. The source
screen shows windows, sessions, assumptions and exact source coordinates.
Completing this transport model does not establish baseline round or time
credibility, executor equivalence or a validated counterfactual.

The network comparison screen places recorded and baseline distributions beside
counterfactual distributions. Both panels share the same round, interval, height
and elapsed-time axes. Counterfactual results always retain a label and hatched
background, including when the baseline is reproduced. Incomplete distributions
remain unavailable rather than appearing as empty successful curves. Exact
integer values remain accessible, and chart transitions respect reduced motion.

Fitting version 17 distinguishes the verified common header prefix from
controller-reported node tips. Every retained header through `through_height`
must match the canonical chain independently at every node. Reported tips may
be ahead of that prefix; a tip behind it or a mismatching retained header is
refused. The API and source screen preserve the checkpoint time, node and full
integer tip without claiming that later headers were verified. An explicitly
earlier checkpoint must match its retained controller phase and precede the
capture cutoff. Changed fitting requires a new source identity; stored
historical experiments remain unchanged.


### Directed network partitions

Network experiments accept either the existing `cut_outgoing` intervention or
an explicit `partition`. A partition lists recorded validator indices as directed
sender/receiver edges for the half-open interval `[from_ns, to_ns)`. Reverse
edges remain available unless separately listed. The registered source determines
node order and bounds every selected node and the simulation interval.

```json
{"source_id":"registered-model","change":{"kind":"partition","from_ns":0,"to_ns":10000000000,"edges":[{"from":0,"to":1},{"from":2,"to":1}]}}
```

Edge order is normalized before hashing and storage. Empty sets, duplicate edges,
self-links, missing endpoints, unrelated fields, unsupported behaviors and nodes
or intervals outside the registered model are refused. The request limit is
16 MiB to bound explicit link samples in a model of at most 256 nodes;
other operator requests retain their existing limits. Existing outgoing-cut JSON
and change hashes remain unchanged. Fitting source and baseline identities are
independent of this additional intervention type.

The network screen supports one `sender -> receiver` index per line and shows
the selected directions in retained experiment evidence. Both interventions use
the official WBFT simulator and independent baseline and counterfactual seeds.
The baseline must still pass its unchanged round and time criteria; a new
partition request never establishes physical network delivery or a real-network
prediction.

### Directed link delay interventions

`set_link_delay` assigns a constant integer-nanosecond delay to selected directed
links. `scale_link_delay` multiplies each existing delay sample by an exact
nonnegative rational and rounds down to integer nanoseconds. Both preserve sample
cardinality, loss probabilities, unselected directions, and the baseline scenario.
A missing explicit link never uses a synthetic fallback.

```json
{"source_id":"registered-model","change":{"kind":"scale_link_delay","from_ns":0,"to_ns":120000000000,"edges":[{"from":0,"to":1}],"scale":{"numerator":"2","denominator":"1"}}}
```

Delay changes apply throughout the registered simulation: `from_ns` must be zero
and `to_ns` must equal its duration. The form states this full-run scope and does
not offer a partial delay window. Partitions retain their existing bounded cut
intervals. Ratio terms are unsigned 64-bit decimal strings, reduced by their GCD
before hashing; the denominator must be positive. Constant and transformed delays
must lie between zero and 24 hours. Source-dependent overflow is rejected before
queuing and rechecked against reconstructed samples during execution.

Existing cut and partition requests and hashes remain unchanged. Retained delay
results show the exact value or rational and the selected directions. Direction
evidence renders at most 100 rows per page, with first/previous/next/last controls
for the complete bounded edge set. These interventions do not establish physical
network predictions; the existing baseline round and time checks remain required.

### Node stop and restart interventions

`node_lifecycle` requests clean full-node stops and persistent restarts using
recorded node indices and exact integer nanoseconds. It supports multiple nodes
and up to 4096 commands. Commands are canonicalized by time and node; two commands
for the same node at the same instant are rejected. Initial startup times, node
options, links, and baseline inputs remain unchanged. The command window is
inclusive, unlike the half-open interval used by partitions.

```json
{"source_id":"registered-model","change":{"kind":"node_lifecycle","from_ns":30000000000,"to_ns":120000000000,"lifecycle":[{"node":3,"at_ns":30000000000,"action":"stop"}],"schedule_policy":"replace_window"}}
```

`merge` retains every recorded command, including later restarts. `replace_window`
explicitly replaces only recorded commands for nodes named in the request inside
the inclusive window. Other nodes and commands outside it stay unchanged. The
retained experiment includes every removed recorded command and the retained
count. At equal times retained recorded commands execute first in source order,
followed by canonical intervention order; this is a model policy, not a measured
physical order. Startup and state checks run before queuing and again at execution.

A clean stop can wait for pending processing or sealing. Its request time is not
its physical completion time. Restart uses the same simulated node filesystem,
WAL, signer state and existing replay settings; it does not reset the chain or
import recorded private keys. These actions differ from an engine-only stop,
where application and transport remain available. The form and retained evidence
show this scope, exact commands and explicit replacements, with bounded tables.
Baseline validation and counterfactual labels remain required.

The simulator may reach its stop height before a later command. Such a request
does not establish that a restart occurred. New lifecycle counterfactual seeds
retain actual `NODE_START` events, their simulated times, run identities and WAL
recovery counts. No start receipt is invented from the requested schedule.
Historical seeds without those observations remain explicitly unavailable, and
baseline seed records retain their existing shape.

### Consensus timing interventions

`set_timing` changes request timeout, minimum block period or round-timeout cap
for the whole registered run, including later node incarnations. `from_ns`
must be zero and `to_ns` must equal the registered duration. Optional `global`
fields apply to every node; explicit per-node fields then take precedence.
Unspecified fields preserve their existing settings, including other fields of
an existing node override. Node indices refer to the recorded validator order.
At most 256 unique nodes may be specified; an empty change is rejected.

```json
{"source_id":"registered-model","change":{"kind":"set_timing","from_ns":0,"to_ns":120000000000,"timing":{"global":{"request_timeout_seconds":"3","block_period_seconds":"2","max_request_timeout_seconds":"0"},"nodes":[{"node":1,"values":{"request_timeout_seconds":"7"}},{"node":3,"values":{"max_request_timeout_seconds":"17"}}]}}}
```

Values are decimal-string integer seconds. Missing fields inherit; an explicit
maximum of `"0"` removes the cap. Timeout and block period must be positive.
Explicit values must fit the simulator's duration domain with the registered
horizon. Unknown fields, null values, duplicate node indices, irrelevant fields
and out-of-scope indices are rejected before queuing. Existing round-timeout
arithmetic is unchanged. Different block periods can cause header rejection;
such violations and incomplete executions remain visible.

The form accepts blank global fields and `-` for inherited node fields. The
experiment summary separates requested values from the resolved before/after
configuration of each node. New timing counterfactual seeds retain actual
journal configuration hashes and parameters for each writer/engine run, plus
round timer arms with exact duration and optional monotonic deadline strings.
WAL-rearmed timers may lack a deadline. Timer evidence retains the first 16 and
last 16 arms per node in time/node/run/engine/generation order, with total and
retained counts. It does not claim to be a complete trace. No observation is
invented from a request, and baseline or historical seed records are not
backfilled. Tables page in groups of 100 rows.

A core revision changes source provenance even when default execution results
remain equal. Register a new source ID for a changed pin; preserve previous
sources and experiments. Resolved settings and simulator observations do not
establish physical network predictions or baseline reproducibility.

### Scenario wall-clock origin

Recorded network fitting binds the declared `origin` to simulated time zero,
including fractional seconds. Every node incarnation retains this per-run UTC
origin and its declared skew. The source response and stored experiment show
`wall_origin`; the execution hash includes its canonical instant. Fitting
version 14 changes this execution scope, so an earlier registered source must
be retained and a changed fitting registered under a new source ID. Historical
experiments without this field remain readable with unavailable clock metadata.

Without an explicit processing policy, the empirical model records that receive
checks and core steps consume no simulated time. Clock alignment does not establish baseline
reproducibility. Round and time
checks remain independent; an unconfigured time criterion stays unproved.

### Header interval baseline evidence

Fitting version 15 binds `wbft-header-interval-baseline/1` to the model hash.
Experiment version 2 derives `baseline_time` from retained canonical recorded
headers and complete baseline seed rows. Storage independently recomputes it
before finalization. Changed criteria require a new source identity; existing
version 1 experiments retain their original unconfigured time check.

The criterion compares the full integer-second header interval distribution
over the same contiguous height range. Nodes do not supply extra independent
observations. Every category is retained, including long intervals. At
significance level 0.01, homogeneous runs use a fixed-row-and-column-margin
probability-mass test. Heterogeneous runs require at least two recorded runs
and use a whole-run CDF permutation test preserving within-run order. A single
recorded chain cannot satisfy that replicate requirement. Homogeneity
non-rejection does not establish independence within a run. See the
[conditional table definition](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.fisher_exact.html).

Bounded complete enumeration is preferred. Larger tables or label spaces use
deterministic conditional Monte Carlo with a plus-one p-value, following the
[random permutation correction](https://arxiv.org/abs/1603.05766). The sample
count is fixed before sampling, up to 200,000 samples and a bounded work budget.
Fixed-sample Bernoulli Chernoff/KL tail bounds quantify numerical uncertainty
with error probability at most 0.000001 per sampled test. The summary includes
their union bound across all sampled tests. Acceptance is unproved if those
bounds straddle 0.01, precision cannot resolve probability-mass ties, recorded
times are missing, or dimension/work limits are exceeded. Monte Carlo never
reports a zero p-value. Exact floating-point underflow retains log(p).

`baseline_time_check` distinguishes `passed`, `failed`, and `unproved`;
`pending` precedes baseline completion. A rejected time distribution yields
`baseline_time_failed` when model and round gates otherwise pass. A failed
baseline retains counterfactual outputs. Statistical non-rejection is
conditional on the stated sampling assumptions and does not prove physical
equivalence. The UI shows homogeneity and comparison methods, numerical bounds,
complete histograms, and assumptions separately from execution completion.

### Recorded processing service policy

Fitting version 16 optionally accepts `--processing-policy native-pre-dispatch/1`
and an explicit `--processing-workers` count from 1 through 256 for the empirical
core model. Registered source configuration uses `processing_policy` and
`processing_workers`. Existing source identities remain immutable; register a
new ID when enabling this policy. Experiment version 2 keeps its header interval
criterion across fitting versions, including previously stored version 15 runs.

The verified native journal decoder extracts whole-step monotonic entry and
completion intervals in the recorded `head + 1` height range. Source fingerprints
are checked before and after inspection. The model retains each original file,
ordinal, writer, engine generation, step, exact integer timestamps, interval and
excluded source position. Measured zero remains a sample; a missing entry stamp
is unavailable. Lifecycle and WAL replay steps are excluded. Missing native
evidence or incomplete in-scope measurements prevent a complete fitted model.

Native nodes sample the retained durations by input kind and protocol code,
preserving sample order and multiplicity. A core input occupies its serialized
service slot before the existing operation dispatches atomically. This is a
declared pre-dispatch approximation: it does not reconstruct internal CPU, WAL,
signing or output milestones. Receive-check costs, frame-only substitutes and
unlisted work classes remain unmeasured and have zero modeled cost. The receive
worker count is declared, not measured; samples do not condition on host load or
internal execution branches. Lifecycle and replay remain synchronous.

Processing evidence and assumptions belong to the model hash; workers and
execution cost samples also belong to the execution hash. Source and stored
experiment screens show measured ranges, paginated samples and exclusions, and
links to original timing records. Enabling the policy does not establish round
or time baseline credibility; those checks retain their independent criteria.

### Per-seed execution diagnostics

New seed results retain the official simulator's violation kind, simulated node
and detail, each final node head, and configured stop height and duration. The
seed API and experiment screen keep these outcomes separate from baseline
distribution checks. Simulated addresses belong to test keys and are not
presented as recorded validator addresses. A progress failure at the configured
horizon remains a failed execution; it does not become a safety conflict or a
complete distribution sample.

Historical seeds without execution details retain their original counts and
status. Their violation kinds and final node heads stay unavailable. No cause is
inferred from a violation count. New results with inconsistent detail counts are
refused by storage. This output metadata does not change fitting or execution
identity, and existing experiments are not rewritten.

### Synthetic epoch membership

`synthetic_membership` changes the official simulator's epoch candidate schedule.
It applies over the complete registered run. Existing node indices, test keys,
links, startup schedule, recorded inputs and baseline execution remain unchanged.
Requested candidate order is preserved. The WBFT core computes actual diligence
and selected validators; candidates are never forced into a fabricated result.

The required `membership` object contains `policy`, `nodes`, `links` and `epochs`.
Use empty node and link arrays for removal-only experiments. Each epoch has a
quoted `block` and an ordered `candidates` array of node indices. Blocks must be
registered epoch boundaries at or before the configured stop height. `merge`
replaces requested blocks while retaining other recorded epoch changes, including
later changes that can reverse an addition. `replace_from_first_epoch` removes
the recorded schedule from the first requested block onward. Original, retained,
removed and effective schedules are stored separately.

New nodes append after all recorded nodes and never join genesis implicitly.
Each requires a unique `alias`, `model: "unmeasured_compat"`, quoted `start_ns`,
complete `timing` (`request_timeout_seconds`, `block_period_seconds`, and
`max_request_timeout_seconds`, all quoted integers), and nonempty `build_delay`
and `import_delay` sample arrays of objects such as `{"ns":"1000000"}`. An
explicit zero maximum removes the timeout cap. Every new node must appear in at
least one requested candidate list. Startup is inside the registered duration;
requests after the actual simulation stops do not create startup observations.

The unmeasured compat model means fresh deterministic test signing keys and
state, optional restart-safety rules off, no WAL replay or takeover floor, zero
processing cost, independent fake application jobs, and a shared manual clock
without skew. Node timing and app samples are declared assumptions, without
recorded measurement provenance. It does not represent production execution.

Every ordered link touching a new node is required exactly once. Each link has
`from`, `to`, `delays` (nonempty `{"ns":"..."}` samples), and quoted `loss_ppm`
from 0 through 999999. Recorded-to-recorded links cannot be replaced by this
change. The model admits at most 256 total nodes, 10000 epoch changes, and 256
samples per app or link distribution, within the 16 MiB request envelope. No
missing node, direction, sample or runtime value receives a measured default.

Stored effects retain baseline and counterfactual execution hashes, synthetic
test identities and assumptions. Counterfactual seeds additionally retain actual
node startup events and the candidate indices, diligence, validator order and
hashes decoded from generated epoch headers. These observations describe the
simulator's longest result chain, not every node's imported chain or universal
agreement. Per-node heads and actual violations remain separate. Requested
epochs without an observed header remain explicit and make the result partial.
Historical experiment and seed JSON omit all new optional evidence fields.

## Dataset export and private deployments

`export --db DSN --dataset NAME --out NEW_DIR [--target private|public]`
creates a logical `wbft-analyzer-dataset/1` bundle. The default target is
private. A public target is a classification check; this command does not
upload or publish anything. Private datasets, their networks or a private
dependency cannot be exported to a public target. A private overlay also
classifies all its exports as private, even when a report contains only
public requirements.

The bundle contains JSONL tables for the chosen dataset and its required
follow, message association and missing-message dependencies; source-schema
identities are retained. Canonical headers are bounded by those datasets'
header copies. Unrelated datasets and network-wide alert configuration are
excluded. Retained input files, replay chains and scenario source objects
are copied with verified SHA256 and byte counts. Storage paths become
relative `object-SHA256` references. Inputs that were never retained cannot
be reconstructed. The bundle is a logical snapshot for inspection and
archival, not a replacement for `pg_dump` or an automatic database import.

Imports, queued/running experiments, deletion and storage adoption prevent
export. All dependencies are locked while a repeatable-read snapshot is
copied, except the children of a follow (the captures of its batches, two
per batch): the follow's lock fences them, since its batches keep them
referenced and cannot change while it is held. At most 10000 datasets are
locked. A new schema table without an explicit export ownership rule also
refuses export. Existing output directories are never replaced. Files have
mode 0600 inside a 0700 directory; `manifest.json` is committed last and
lists each table/object's digest, size, scope and deliberate exclusions.
A directory without that manifest is incomplete. Failure or cancellation
removes only files created by that invocation.

The stock binary admits only its embedded public requirement and catalog
sets. An operator may build a separate private binary with `go build
-overlay OVERLAY.json`: an operator-owned `internal/withheld` package,
blank-imported through an overlaid command source, calls
`privacy.RegisterExtension` from `init`. Each extension supplies an exact
inspector build name, complete requirement set and complete catalog hashes.
Registration copies the sets and closes at first policy use. An extension
cannot alter the public profile or grant public classification. There is
no stock environment variable or request that adds trust. Keep overlay
sources and private specification inputs outside the checkout.

Use a separate database/schema for each deployment class. Migration 28
claims that scope and attaches previously unowned reports to dedicated
`report:SHA256` datasets without changing their verdict rows. Private
migration classifies all existing networks/datasets as private. Once a
scope is claimed, a binary of the other class refuses to open it. A copied
database still requires verified input adoption into its own namespace
before retained objects can be exported; physical ownership metadata is
never included in the bundle.

Report list and detail responses retain the writer's `inspector_build` and
the owning dataset's `visibility` separately. The verdict screen identifies
each report column with its original run and report ID, writer build and
stored scope. A public inspector report stored in a private deployment
still identifies its writer as public while its stored scope is private.


### Measured scheduler records from R01

Message normalization version 11 reads `scheduler_trace`, `timer_operation`
and `scheduler_step` records exported from measured WBFT journals. The API
and message screen filter these types and retain each original file, line,
sequence and journal segment/offset. A signed `own_input` also serves as its
original step witness and preserves measured entry clocks when available.

Snapshot declarations retain version and operation/step counts, with no
measured wall or monotonic timestamp. Operations preserve exact decimal
counters, original arm context, full height/round, mutation clocks and timeout
hashes. The screen distinguishes the unavailable declaration clock from
measured operations and shows the arm, deadline and callback cause separately.
Missing WAL entry measurements stay absent.

The reader validates closed metadata, complete snapshot counts, operation
sequence continuity, unique source positions and step identities before
emitting any new source metadata. Damaged snapshots cannot leave a readable
prefix that appears complete. Use a fresh dataset for the new normalization
identity. Consensus cancellation verdicts remain the inspector's responsibility;
authenticating source coordinates requires a separate retained-journal audit.


### Cache decisions and queued writes

Message datasets retain closed WBFT cache metadata from R-01 dumps and raw
journals. The message browser separates cache-local mutex sequence, writer-local
enqueue identity and physical write callback time. Open a selected frame's cache
operation, empty-cache declaration or snapshot declaration by its exact retained
file ordinal. Journal sequence numbers and large cache or attempt IDs remain
strings throughout storage and the API.

A complete snapshot validates counts, source coordinates and queue identity
context. Incomplete traces and unavailable observer identities stay explicit;
the analyzer does not infer an operation from adjacent records, timestamps or a
peer/key FIFO. Cache behavior verdicts belong to inspector reports. A successful
write does not prove delivery, and a recorded write of a suppressed decision is
retained for inspection. Declarations and suppression callbacks have no measured
clock. The relationship reveal and source focus respect reduced-motion settings.

Suppression records may retain inherited R-01 timestamps. Normalization keeps their callback clock unavailable; cache declarations still require their explicit unmeasured clock shape.

Log normalization version 2 discloses duplicate context fields on records outside the selected log profile as `out_of_profile_duplicate_context`. These records contribute no events or context values. Relevant records, malformed JSON and ambiguous reserved envelope fields remain invalid. Full source hashes and original line numbers include every input line.

### Recorded application sync controls

Message normalization version 14 reads WBFT sync trace versions 1 and 2 from
raw journals and R01 exports. Version 2 is declared by a node that pauses its
core during a resynchronisation or limits its stop before the first successful
synchronisation; its sync records may carry the reported gap and the reason
and limits of such a stop or start. These fields are not retained, and a
version 1 journal that carries them is refused. Submitted notifications and actual node handling keep
separate request/processing identities, original order and exact decimal
counters. Repeated handling and superseded notifications remain visible. A
snapshot declaration can share one source row with scheduler/cache metadata.

The message browser shows the recorded sync state, actual handling action,
first-success guard, running state and call error flag. Requested records do not
measure engine or guard state; their raw padding is not presented as a measured
state. Actual control calls retain next-event cursor bounds
`[event_before, event_after)`, including empty ranges and failed calls. These
bounds are separate from journal sequence numbers and clocks. No event boundary
is reconstructed from timestamps.

Open a retained snapshot or submitted request by its original input, filename
and ordinal. Request links validate writer identity, state and exact journal
segment/offset. Incomplete sources retain explicit coverage and no invented
request coordinates. Unknown versions, ambiguous identities, invalid declared
counts, forged references and source changes are rejected before source
evidence is emitted. Legacy inputs remain supported; a fresh dataset uses the
new normalization identity.

Source completeness describes retained context, not whether every notification
was handled. It does not independently authenticate an external downloader
result, match canonical event bytes, or decide consensus conformance. Those
questions require their own source audit and inspector verdict. Original-source
reveals respect reduced-motion settings.


### Typed downloader notification sources

Message inputs of kind `sync_notifications` read `wbft-sync-notifications/1`
JSON Lines files from a dedicated immutable directory. Use safe ASCII `.jsonl`
filenames and retain each process run once per input. The manifest declares
network identity; the typed file itself contains no chain ID or genesis hash.
Its header binds the original recording node and process run.

The reader preserves notification order, exact decimal sequences and downloaded
header numbers, available posting clocks, and original header/footer metadata.
A posting clock supplies no canonical event boundary or monotonic measurement.
Headers and footers have no original notification sequence: their normalized
sequence stays empty and PostgreSQL migration 31 stores its absence. Other
record types still require their original sequence and retain uniqueness.

Closed field validation rejects unknown metadata, missing booleans, ambiguous
process identities, contradictory counts and source changes before projection.
Missing footers or final line terminators retain incomplete file coverage; an
original producer completeness claim stays separate from retained-byte coverage.
File hashes and exact input/file/row pointers open each original header/footer
from the messages page. Notifications have no protocol payload or inferred core
request association. They do not independently authenticate a downloader result
or establish consensus-policy success. Source reveals respect reduced motion.

#### Selected step records for independent inspection

In the reconstruction view, select an input and use **Download step for
inspection**. The file retains the selected height status, source fingerprints,
original processing sequence, reconstructed ordinal, observation instance and
observable state/action difference candidates. It excludes paths and raw
payloads. The file checksum is shown when the browser supports it.

The same record is available below the result at
`/reconstruction/{reconstruction}/steps/{position}/review`. `position` is the
one-based comparison page position, not an original source sequence. An old
result without the required source identities returns 409; absent steps
return 404.

For an offline execution, use `reconstruct --execute --review-position N`
with the original manifest and height range. This emits one
`wbft-reconstruction-review/1` record instead of the complete result.
The parent identity hashes the compact typed execution result, while a
packet's file checksum covers its own exact bytes.

Pass the file to `wbft-inspector reconstruction --packet FILE --sha256 HASH`.
The independent reader checks the bounded typed record and optional expected
checksum. Packet validation keeps `specification_verdict: not_evaluated`;
it cannot authenticate source truth or determine specification compliance
without the original evidence. A partial or unapplied step stays labelled.

### Execution-state evidence for epoch key claims

Attach independently authenticated state evidence to an existing completed
WBFT governance capture and an explicit completed header dataset:

```
wbft-analyzer ingest state-witness --db DSN \
  --dataset-id N --headers-dataset-id N --manifest FILE --root DIR
```

The `wbft-execution-state-witness-input/1` manifest contains `format`, `node`,
`config`, `genesis`, and `points`. `node` must match the governance source's
address. It is a declared source association, not proof of a remote peer's
identity. Each file reference contains its relative `path` and exact `sha256`.
`config` references the original chain configuration or full genesis JSON;
its extracted config bytes must hash identically to the header import.
`genesis` contains `kind` (`header_rlp` or `block_rlp`) and `file`. Each point
contains a decimal uint64 `index`, a `block` with explicit encoding and file,
and original JSON-RPC `request` and `response` files for `eth_getProof`.
Every source must be a regular file inside `--root`; symbolic links and root
escapes are refused.

The reader verifies the original request ID, method, account, exact storage
key set and fixed block tag. It decodes the WBFT header RLP, authenticates the
account and storage leaves under that header's state root, and checks the
complete candidate/key read set for a reviewed contract runtime. The effective
configured contract includes registered upgrades at the point's full height.
Unknown code/layouts, missing slots, conflicting metadata, changed files and
invalid proofs are refused. A proven zero differs from a missing proof.

Limits are 1 MiB per manifest, 256 points, 16 MiB per source file, 256 MiB for
all source reads including the final checksum pass, and 32 MiB for the safe
projection. Proof nodes, raw public-key bytes, RPC payloads and local paths do
not enter the stored witness. Keep original sources separately if subsequent
independent proof verification is needed.

Migration 33 stores immutable witness metadata and indexed points owned by
the governance dataset. Export includes its current header dependencies and
preserves unavailable links after a header source is deleted. Each read checks
the completed header source, network, active build visibility, configuration digest, canonical full
number/hash and epoch fields again. Deleting or changing that source cannot
leave a stale verified key result or silently select a different header source.
Conflicting or truncated witness sets remain ambiguous.

The governance and header views distinguish verified, different, ambiguous and
unverified candidates-without-keys claims. Expand a witness to inspect the
proof/context/key checks, candidate key availability and source digests.
Reveal effects respect reduced-motion settings. Normalization version 3 also
preserves whether `NoKey` was actually supplied: missing, null and older empty
claims are not promoted to verified empty lists. Existing nonempty claims keep
their original values.

Read one index at
`GET /v1/networks/{net}/datasets/{dataset}/governance/state-witnesses/{index}`.
It returns at most twenty witnesses and an explicit truncation flag. Evidence
also accompanies governance header contexts and exact-hash header governance
claims. An epoch key match does not verify diligence, validator selection,
aggregate seals, transaction causation or complete governance history.


Operation details keep source-supplied annotations separate from decoded input
and independent replay. When an executing proposal ID or validator-change
annotation was not supplied, an explicit availability note identifies the missing
fields. A reported zero proposal ID remains a valid value. Decoded calls, logs
and replay evidence do not fill missing source annotations.

### Capturing execution-state witness sources

`capture state-witness` writes the sources of `ingest state-witness` (above)
from a running archive node in two steps:

```
wbft-analyzer capture state-witness --rpc URL [--compare-rpc URL] [--rate R] \
  --contract ADDR --heights H1,H2,... --root DIR --config FILE [--node ADDR] --out DIR
wbft-analyzer capture state-witness --manifest-only --contract ADDR --heights H1,H2,... \
  --root DIR --config FILE --blocks DIR --node ADDR --out DIR --manifest FILE
```

The exact storage key set follows from stored values: the candidate count
gives the array entries, the entries give the positions and key heads, and
nonzero heads give the two key words. For each height the first step therefore
requests `eth_getProof` repeatedly, starting with the count, until a response
proves exactly the requested keys and those keys are the complete read set.
The rule is the reader's own (`statewitness.ProofKeys`). Every response is
verified under the `stateRoot` of `eth_getBlockByNumber` and decoded before
anything is written. The last request and the node's response bytes are
written to `DIR/<height>.req.json` and `.res.json`. `--compare-rpc` sends the
same final request to a second implementation; its result must be the same
after hex normalization. `--node`, when given, must be the address that
`wbft_nodeInfo` reports.

The second step uses no RPC, so it can run after the node has stopped and its
blocks were exported to `DIR/%012d.rlp` (block 0 is the genesis block). It
writes the manifest and checks it with the reader of `ingest state-witness`,
each proof again under its block file's state root; a refused point names
its height. The output lists each point's candidate count and epoch key
comparison.

Heights are decimal and repeats are captured once. `--config`, `--out` and
`--blocks` are relative to `--root`, the directory later given to `ingest
state-witness`. The contract must be the configured validator contract at
every height. Existing files are never replaced. Exit codes: 64 usage or an
existing output, 65 a refused source, 69 an unavailable endpoint, 70 a write
failure.

### Independent governance registry transitions

Replay the same checksummed original genesis and complete block sequence with
storage-transition observation enabled through a separate operator command:

```
wbft-analyzer ingest governance-transitions --db DSN \
  --dataset-id GOVERNANCE --headers-dataset-id HEADERS \
  --manifest FILE --root DIR --helper BINARY --helper-sha256 SHA256
```

The trusted binary is built from `tools/execution-witness`. Helper selection,
fingerprint and mode are independent of the source manifest and public HTTP
input. The loader authenticates the complete original replay, strict transition
report, transaction identities, storage phases and epoch candidate/key bindings
before returning an opaque bundle. A serialized report cannot construct one.
Replay and transition rows commit atomically against the selected completed
governance and canonical header sources. Repeated attachment is idempotent;
conflicting immutable content is refused.

Governance header contexts include independent `transitions` evidence for source
operations and validator-change entries. The view separates before/after
candidate membership and order, key and operator changes, proposal status and counts, reverted writes,
system phases and the next replayed epoch registry. A reviewed effective root
transaction can establish `verified_transaction_effect` for registry changes.
Unknown runtime, unmatched or nested source calls, missing dependencies and
overlapping system effects leave causation unestablished. Header-only state and
the next epoch never establish the transaction that caused validator selection.
The original capture annotations remain intact.

All canonical bindings are checked again on reads. Deleting the specifically
selected header source invalidates the replay dependency even if another source
has identical headers. Logical export includes transition rows and the surviving
canonical dependency; deleting their governance owner removes them. Lists retain
at most 20 witnesses with explicit truncation and conflicting evidence. Raw
storage values, slots, public keys, calldata and VM returns are not exposed.

### Registry effects retained through an epoch

The epoch view can follow a registry effect back to its original governance
operation. `GET /v1/networks/{net}/headers/{index}/registry-effects` lists
replayed epoch states and transaction effects in stable source order. The
`limit` is 1..20; follow `next` to reach the complete row set. State rows remain
visible when there is no transaction effect, including candidates without keys.

`verified_retained_registry_effect` requires the original capture and canonical
header/configuration dependency, an exact matching root operation, and the
complete transaction/system interval through the next epoch. A removed and
re-added candidate, an unavailable phase, or a later retained write to the
effect's storage fields prevents attribution. Reverted writes and unrelated
proposal counters are kept separate. Epoch candidate order and selected key
digests are compared with the canonical header. Retention does not explain
validator selection, diligence or the entire epoch change.

Each row links the original capture snapshot, request and operation entry.
Operation references and attached witness comparisons are independently bounded
at twenty; conflicting or truncated comparison sets remain unverified. A cursor
binds the canonical epoch hash and immutable source set. A changed set returns
409 and requires refreshing from the first page. Current source binding is
rechecked on every page, so deleting the selected header source invalidates
attribution even if matching alternate headers survive. Historical replay
retention remains visible separately from current attribution.

Candidate tables support bounded local pages, and effect selection/reveal motion
respects the motion control and reduced-motion preferences. Empty results do not
establish absent operations or complete history. Genesis registry state remains
separate from its initial validator set. Existing source annotations and
governance responses are preserved.

### Independent governance execution evidence

An operator can replay a complete original block sequence with the separate
`tools/execution-witness` module and attach the result to an existing complete
governance capture and a specific complete canonical header dataset:

```
wbft-analyzer ingest execution-witness --db DSN \
  --dataset-id N --headers-dataset-id H --manifest FILE --root DIR \
  --helper BINARY --helper-sha256 SHA256 --timeout 5m --work-dir DIR
```

Build and review the helper independently, then obtain its SHA-256 outside the
source manifest. Its implementation origin, version and module checksum must
match the pinned execution implementation. HTTP requests cannot select a local
executable, source path or command arguments. The main analyzer's consensus and
Ethereum trie dependencies remain unchanged.

The helper manifest and bounds are documented in
[the helper module](tools/execution-witness/README.md). It requires original
full genesis JSON and every full block RLP from zero through the selected end;
header-only inputs cannot establish execution. Original files and the helper
are snapshotted privately and fingerprinted again after execution. Every
transaction/receipt root, gas total, final state root and block hash must agree.
No completed witness or verified prefix is accepted after an incomplete replay.
Only metadata and digests cross this boundary; raw calldata, return bytes,
log data, keys, arbitrary error text and local paths are not retained.

The capture must match the declared source node, network, chain, genesis and
both identity bookends. Replay must cover the capture's entire requested range.
Every non-genesis replayed block, including the prefix before that range, must
have the exact full height, hash and parent hash in the explicitly selected
canonical dataset. Its configuration digest must match the original genesis
configuration. Attaching a result is atomic and immutable; repeated identical
imports are idempotent. Exports include the canonical dependency, and deleting
that dependency leaves historical evidence with an unavailable binding.

Operation header contexts include execution evidence for bounded operations,
proposal history and validator-change operation rows. Reads re-evaluate all
canonical/configuration/visibility bindings. Call identity, transaction index,
input digest, source block hash, effective/view flags, result and ordered receipt
logs are compared separately from the source's own verification label. Named
VM errors require the effective configured address, observed runtime code hash
and canonical ABI return encoding. Unknown runtimes and malformed or unknown
returns do not borrow names from source claims. Unreported source block hashes
remain unverified. Nested source paths remain unmapped until an independent
path contract is established; observed VM child ordinals are not that contract.

The screen shows replay, canonical binding, source comparison, safe error
classification and observed calls. More than twenty witnesses or conflicting
results remain ambiguous; no latest row is chosen to make a match. Receipt
outcomes and named return values do not establish the original throwing call,
proposal causation, epoch change causation or complete governance history.

### Partial light checks in seed diagnostics

Seed execution records retain optional `light_checks` observations from the WBFT simulator. Each row records the simulated node, full block number, block hash, header-only verdict, reason and the separately observed epoch candidate-state verification result. The diagnostics view keeps `CANNOT_DECIDE` visible even when the epoch candidate check succeeded, and pages these records in groups of 100. Multiple signed copies can produce multiple checks for the same block.

Historical outcomes without these observations keep their existing JSON representation. The view displays only retained observations. A simulation with no recorded violations still carries any partial header-only checks separately.

Recorded and requested candidate selection epochs are translated to the model input height required by the active rule. Membership evidence lists these input heights separately from observed governance events. Requests that would alter an earlier epoch are rejected. Candidate membership is an input; each run recomputes diligence and validator selection.

Recorded local `reset_height_state` and `scan_ready_backlog` options are retained
in exact journal masks for scenario construction and core re-execution. A known
mask does not establish a complete improvement profile, runtime/WAL evidence or
measurement eligibility. Unknown bits remain unsupported. The previous core
identity remains distinct from the current pinned source.

Recorded local `cancel_stale_retries` and `follow_higher_rounds` options retain
their exact masks during scenario construction and core re-execution. Known
flags do not supply missing runtime, WAL, signer or measurement evidence,
and do not establish a complete improvement profile. Earlier pinned source
identities remain distinct. Unknown bits remain unsupported.

Recorded `bind_prepared_certificate`, `drop_unbound_extra_seals` and
`resume_round_proposals` flags retain their exact masks in scenario inspection
and replay. A recorded local option does not establish runtime/WAL/sign-floor
or measurement evidence, and does not imply a complete improved profile.
Unknown flags remain unsupported; historical core sources stay distinct.

Recorded `refresh_round_certificates` and `clear_current_extra_seals` flags
retain their exact masks in scenario inspection and replay. The recorded
local options do not establish runtime/WAL/sign-floor or measurement evidence
and do not imply complete-profile acceptance. Unknown flags remain unsupported;
historical core source identities stay distinct.


Recorded local `validate_round_proposals` retains its exact option mask in
scenario inspection and replay. Prepared reproposals validate the selected local
candidate; this option does not establish application execution or full-profile
acceptance. Native journal and scheduler readers retain `round_proposal` as a
separate local wait, including full view, generation and four-kind cancellation.
The message browser labels it **Local proposal wait**. A matching expiry causes
the core to recheck the current candidate. It is not a received-message timer or
proof of physical reception. The local timer and checkpoint format extension
requires a compatible reader; historical three-timer records remain distinct.


Recorded local `cap_initial_round_timeout` retains its exact option mask in
scenario inspection and replay. It changes ordinary local timer arming when
the base exceeds a positive cap, while the public reference computation stays
available. A recorded option does not establish runtime, WAL, signing-floor,
physical timing or complete-profile evidence. Historical source identities and
unsupported flags remain distinct; reference conformance scopes are unchanged.


Recorded `use_future_time_allowance` and `limit_future_proposal_wait` retain
exact local option masks in scenario inspection and replay. A native HEALTH
record can distinguish a received proposal from a local candidate and show
its original requested wait and round-timeout limit as decimal nanoseconds.
These lengths do not measure elapsed or remaining time. Missing evidence
remains unknown; historical source identities and unsupported flags remain
distinct. Runtime, WAL, signing-floor and physical-profile scopes are unchanged.


Recorded `require_initial_round_budget` and `preserve_round_deadline` retain
exact local option masks in scenario inspection and replay. Scenario startup
checks the resolved initial timeout against the block period; recorded core
replay compares the recorded inputs and outputs without claiming that it
performed the original node startup checks. Accepted-proposal reservation
policy and normal restart controls preserve their separate evidence scopes.
Historical source identities remain distinct from the current linked core.
Runtime, WAL, signing-floor and complete-profile scopes are unchanged.


### Recorded local pause policy

The recorded `keep_stopped_peers` selection uses the existing core option mask.
It is an optional local receive policy: a paused engine drops consensus frames
without requesting their peer's disconnection. These frames enter neither the
receive queue nor the known cache. Normal engine restart restores the usual
receive checks. The recorded mask, source identity and explicit profile evidence
remain distinct; an older producer keeps its original identity.

Logical core replay and model reconstruction preserve these options. They do
not establish actual peer retention, receipt of a paused frame, complete remote
lifecycles or reference conformance of the changed stopped-engine behavior.
The existing reference verdict scope and historical observations remain intact.

## Deferred message source evidence

Journal message sources and closed replay steps expose `deferred_origin`
separately from functional comparison. It identifies the original writer run
and capture, with a verified or unavailable physical-source status. Missing
or pruned captures do not prevent closed replay of retained inline inputs.
A matching packet in a later run cannot substitute for the original capture.

Receipt times belong to the original writer's monotonic clock. Cross-run
elapsed time remains unavailable. Timed or scheduled replay requires a
verified capture in the same writer run. Recorded receive profiles are retained
in source metadata and passed to the simulator with exact limits and WAL replay.
The receive lane currently supports atomic receive/core processing; positive
pre-dispatch service samples remain unavailable for that lane.

## Recent observation journals

Message ingestion recognizes the explicit recent-observation journal profile.
Selected segment records show full-width activation and retention H, policy
digest, history/replay bounds and exact policy limits. The checkpoint indicator
states whether a writer recorded a checkpoint that still needs its independent
canonical-chain anchor; imported metadata does not authenticate that state.

Original closed replay uses the released core profile to verify checkpoint and
bounded observation transitions together with the recorded core output digests.
Recorded application answers remain recorded answers. The network scenario
fitter refuses observation-enabled nodes until its execution model can preserve
their carrier and state rules. A legacy model cannot silently replace that
profile. Economic participation weights remain a separate policy.


Explicit `consensusRules.blsRandao` activations are read through the pinned WBFT
configuration and event schema. Recorded full-width activation metadata remains
available to the normal scenario and journal analysis; the simulator uses the
same registered-key reveal format across activation and epoch boundaries.
Independent inspector verdicts retain their stated scope, including undecided
BLS signature checks when an independent verifier is unavailable.

Recorded `bind_fresh_proposal_author` local options are retained in node
configuration and scenario reconstruction through the pinned consensus module.
Exact version, full commit and checksum metadata identify the reexecution
implementation. Unknown option bits remain unavailable; independently scoped
inspector verdicts retain their existing coverage.

### Participation observation reports

Open `#/observation-bands` to inspect a UTF-8 `wbft_observationBand` result or JSON-RPC response up to 64 KiB. The tool checks declared counts and exact arithmetic without storing a report, querying a node or running a replay. It separates availability, no history, insufficient history and each phase's observed band. Source identities remain node-reported; matching arithmetic does not authenticate ancestry, signatures, membership or state roots, and supplies no eligibility or reward decision. Phase marks preserve exact decimal values and respect reduced-motion preferences.

## Original round-change retry sources

`wbft-analyzer retry-sources --journal DIR --source-limits FILE` checks original
retry evidence through the pinned WBFT source checker. Supply the explicit
positive JSON limits described by `wbft-journal check-round-change-retry`. The
64 KiB limits file rejects unknown fields, duplicate keys and trailing values.
The reader caps the original record count before retaining relevant sources;
checker byte budgets apply after record decoding. They are not heap, segment
allocation or node operating limits.

The check joins core execution, original timer ownership, public signer state,
later own-message WAL frames and cache decisions. Output contains the
conditional source result without copying secret keys or host paths. Exit 0
means conditional consistency, 69 means unavailable evidence, 65 means invalid
input or contradiction, and 64 means usage error. Physical status remains
unavailable; this is not a delivery, durability or functional runtime replay.

The ordinary legacy cache projection refuses retry declarations and retry
owner records atomically, including sources without a header declaration.
Closed legacy reexecution reports that the dedicated source check is required.
Use original journals, not a legacy cache projection, for this policy. Old
disabled-profile input retains its existing behavior.

### Original receive failure sources

`wbft-analyzer receive-failures --journal DIR --source-limits FILE` reads the
original closed journal through the WBFT source checker. The limits JSON uses
`Caches`, `Inbox.{Operations,Entries,Peers,Frames,Bytes}` and
`Inbox.Core.{Records,Runs,Steps,Environments,Outputs,Bytes}`; every value must
be positive. Limits metadata is at most 64 KiB. Input fingerprints must agree
before and after checking. Record decoding precedes retained-record limits,
and byte budgets are inspected after collection; these are not heap bounds.

The complete source result keeps executed checks, verified failures, cache
lookups and consumed cached failures separate. Exit 0 means conditional source
consistency, 69 means unavailable, 65 means contradictory or invalid input,
64 means usage error, and 70 means output failure. Missing original evidence
and unsupported restored prefixes remain unavailable. No physical delivery,
verification CPU saving, or functional replay is certified. General message
projection and reexecution require this dedicated source check for the new
profile; they never turn a cache hit into an executed check or acceptance.

### Restore records of several runs

A node that starts several times within one height can restore the messages of
several runs. A journal with restore sources then has a restore record of the
second version. `retry-sources` and `receive-failures` read it as they read the
first version. The core plan reads all steps and reports
`runtime_sources_require_dedicated_check`: message projection and reexecution
have no model for these sources, but the journal is not damaged.

A restore record of a later version than this analyzer knows is reported as
`unknown_restore_record_version`, and the two source checks return `unavailable`
(exit 69). No result is derived from such a record; the core plan keeps the steps
before it as not possible. Use an analyzer that knows the version.

### Epoch information presence policy

Recorded `check_epoch_info_presence` selections retain their exact local option
mask through journal inspection and normal core replay, including the separate
import-result observer. Core replay does not reexecute application header
validation or establish physical process reconstruction.

### Validator startup availability observations

Recorded `defer_validator_start` keeps its exact option mask, ordered validator
lookup answers and five pre-Start generations during closed core replay. The
local `validator_start` timer appears as **Validator startup wait** with its full
height, round, generation and timeout hash. Native journals and scheduler
snapshots retain all five cancellation kinds. Decoding this metadata does not
prove arm ownership, delivery, signing, application execution or physical recovery.

Event files and node logs name the same timer, and the replay state lists it as
`validator_start`. The round analysis never takes its expiry, or a node record of
a timer without a name, for the end of a round. A dataset that was imported before
the reader knew this timer does not have it; import the original files under a new
dataset name.

Missing nil-versus-empty validator key witnesses remain `unsupported_profile`
and not comparable; they are not successful replay or an output mismatch.
Selected restore or original WAL-read sources remain explicitly
`validator_start_restore_unavailable` in the core plan. The independent restore
model does not implement the selected functional history. Existing default
profiles keep their prior interpretation.


### Recorded chain signing context

Original journals with a supported chain-domain declaration recover message
signers using that segment's validated configuration, chain ID, genesis and
activation height. Each round-change uses its own full sequence. The message
source panel shows the public declaration fingerprint; recovery is not proof
of validator membership or independent genesis authentication. Writer-domain
changes are rejected across intervening runs. A bounded optional writer index
preserves legacy streaming on legacy-only overflow; a subsequent selected
profile is unavailable when that prefix can no longer be bound.

Future signer/core/domain profiles and configured missing domain descriptions
remain unsupported, distinct from malformed supported sources. Dedicated retry
and failed-receive source checks retain `unavailable` outcomes for them.
Independent selected-profile physical/full-runtime restoration remains
unavailable. Naked frame and text-log APIs retain their legacy interpretation.
R01 cannot carry the chain domain; use original journals or original-segment
bundles. Recorded-message interventions requiring the legacy model are
unavailable for selected domain records. They are not reinterpreted with a
legacy signature recovery operation.

Message dataset metadata includes the additive `signing_normalizer` marker so
an older dataset projection is not reused as a chain-domain result. The base
normalizer and legacy input contracts are preserved. Existing datasets remain
historical observations and are not silently rewritten.
A dataset name created without this signing marker must be imported under a
new name. A conflicting old name is rejected; the old dataset is preserved.
Known chain-domain markers in naked frame JSON are unsupported even when
empty or malformed, and their readable prefix is not emitted as legacy data.
