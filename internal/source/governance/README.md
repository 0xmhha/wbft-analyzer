# Governance capture reader

This package reads the WBFT governance RPC contract without an execution-layer dependency. It collects `wbft_mirror`, `wbft_mirrorState`, `wbft_govOps`, `wbft_govProposal`, `wbft_validatorChanges`, and `wbft_mirrorFaults`, with `wbft_nodeInfo` identity bookends. The bookends must agree on node address, chain ID, and genesis hash. Heads may move during collection, so the snapshot always records `atomic: false`.

Archive format `wbft-analyzer-governance/1` records the requested range, instance and proposal selections, ordered method/parameter pairs, and supplied JSON-RPC envelopes. `Load` returns the supplied archive digest. `Fetch` uses one client sequentially and labels reconstructed envelopes explicitly; their hashes are not hashes of original network packets. Normalization retains request ordinals, scopes, availability, error codes, and envelope hashes. Transport endpoints and arbitrary error text are omitted.

Ranges use canonical uint64 hex quantities and contain at most 1,024 indices. Fault and gap rows lie within the requested range, with one exception: a gap with known bounds may be recorded after the range when its bounds overlap it. A rebuild records its gap at the rebuild height, after the blocks it covers, so a range inside a rebuild gap would otherwise receive no gap at all and look like complete history with no operations. Such a row keeps its own record index. A gap without bounds and every other fault must lie within the range, and a gap is reported at most once. Other quantities remain exact hex strings; chain IDs and full node head heights use exact decimal strings. A bounded operation request, a historical state request, and a proposal's full history/current state retain separate scopes. Empty available lists, unavailable calls, legacy gaps without bounds, zero bounds, nullable annotations, and optional state fields remain distinguishable.

Calldata, log data, descriptions, and unsupported annotations retain only hashes and byte lengths. Allowlisted function arguments use standard EVM ABI decoding; noncanonical or unknown calls retain their original outcome claims without invented arguments. Mirror authority, health, verification, projection modes, and epoch differences remain source claims. Canonical header binding and evidence for a validator-change cause belong to the ingestion and analysis layers; this reader does not infer those links.

## Dataset ingestion

```sh
wbft-analyzer ingest governance --db "$WBFT_ANALYZER_DB" --name governance-capture --archive capture.json
wbft-analyzer ingest governance --db "$WBFT_ANALYZER_DB" --name governance-live \
  --rpc http://127.0.0.1:8545 --from 0x1 --to 0x40 \
  --instance 0x1111111111111111111111111111111111111111 \
  --proposal 0x1111111111111111111111111111111111111111:0x1
```

To keep the source bytes, capture the archive from the node first and ingest the file later:

```sh
wbft-analyzer capture governance --rpc http://127.0.0.1:8545 --from 0x1 --to 0x40 \
  --instance 0x1111111111111111111111111111111111111111 \
  --proposal 0x1111111111111111111111111111111111111111:0x1 --out capture.json
wbft-analyzer ingest governance --db "$WBFT_ANALYZER_DB" --name governance-capture --archive capture.json
```

`capture governance` takes the scope flags of the RPC ingest and issues the same requests. It writes the fetched archive as its exact JSON encoding, without a trailing newline, so the file SHA-256 is the source digest that `ingest governance --rpc` records for the same replies. Its envelopes are client-reconstructed, as in the RPC ingest. The file is created only if it does not exist (mode 0600), and it is read back and normalized before the command succeeds. The output reports the file SHA-256, the call count and the operation, fault and gap counts. Gap rows recorded after the range whose bounds overlap it are kept, as the reader accepts them. A scope that the reader refuses, including a range of more than 1,024 indices, exits with 64 before any request.

The range and selections are explicit. Instance and proposal flags are repeatable. Archive input cannot be combined with RPC selectors. Proposal history may contain operations outside the bounded range and is stored under its own original request ordinal and scope.

The database stores the normalized capture, original envelope digests, source digest, and request-linked operation, fault/gap, historical state, proposal, and validator-change rows. It never retains the archive file, endpoint, opaque calldata, log data, arbitrary description, or error message. Completion and all rows commit together. An identical capture is skipped; a reused name with changed source configuration or normalized content is refused. Available empty results report zero operations; unavailable operation calls report a null count. A legacy gap with unknown bounds remains distinct from a known zero bound.

Dataset listing supports `kind=governance`. Dataset export includes all owned governance rows and their request pointers; deletion cascades through those rows. These records are source claims. Ingestion does not authenticate a remote node, verify governance execution, bind a claim to a canonical header, or infer a validator-change cause.

Optional `blockHash` fields on operations and validator-change records retain the original stored block context as `block_hash`. Missing, null, and zero hashes remain unknown; the reader never substitutes a transaction hash, current mirror hash, or a nearby block. Known hashes are fixed 32-byte values normalized to lowercase. Conflicting known hashes at one index in one operation list, and conflicts between a change record and its nested operations, are rejected. Missing nested hashes are not filled from the parent record. Separate non-atomic requests retain separate claims.

New ingestions use normalizer `wbft-governance-normalization/3`; existing version 1 and 2 datasets remain readable. Version 3 retains whether the epoch `NoKey` list was explicitly reported: missing and null are distinct from an explicit empty array. An older empty list cannot establish that the field was present. Use a new dataset name when re-ingesting an archive under the newer normalization contract. A stored source block hash alone does not establish canonical header binding, independent execution verification, or a validator-change cause.
