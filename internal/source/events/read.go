// Package events reads metadata-only WBFT event streams using the pinned schema.
package events

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/event/schema"
)

const Profile = logs.EventProfile
const Normalizer = logs.EventNormalizer

// noSigner is the node address in the records of a node without a signer.
const noSigner = "0x0000000000000000000000000000000000000000"

func SchemaHash() string { x := sha256.Sum256(schema.File()); return hex.EncodeToString(x[:]) }

// Read refuses duplicate keys, cross-node identities and repeated/decreasing
// sequence numbers within a run. A new run requires a unique NODE_START at
// sequence zero; native apps append these boundaries across restarts.
// A node may run without its signer between runs with it. Such a run has the
// zero address in every record; it is read as a run of node, and each of its
// events and the statistics say that it had no signer.
// Sequence gaps and monotonic regressions stay diagnostic;
// timestamps are never corrected. Diagnostics do not echo raw records.
func Read(ctx context.Context, r io.Reader, node, input string, emit func(logs.Event) error) (logs.Stats, error) {
	var stats logs.Stats
	check, err := schema.Load()
	if err != nil {
		return stats, err
	}
	h := sha256.New()
	sc := bufio.NewScanner(io.TeeReader(r, h))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var run string
	var unsigned bool // the current run has no signer
	seenRuns := map[string]bool{}
	var lastSeq, lastMono uint64
	var previous time.Time
	var earliest, latest time.Time // of the current run without a signer
	for sc.Scan() {
		stats.Lines++
		if err = ctx.Err(); err != nil {
			return stats, err
		}
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		m, err := object(raw)
		if err != nil || check.Validate(raw) != nil && !observationUnavailable(check, m) {
			stats.Malformed++
			continue
		}
		var who, engine, wall, typ string
		_ = json.Unmarshal(m["node"], &who)
		_ = json.Unmarshal(m["run"], &engine)
		withoutSigner := who == noSigner && node != noSigner
		// The address stays the same within a run.
		foreign := who != node && !withoutSigner || engine == run && withoutSigner != unsigned
		if _ = json.Unmarshal(m["type"], &typ); typ == "dropped" {
			// A writer's loss report has no sequence or clock of its own. The
			// lost records stay a sequence gap of the next record.
			count, err := strconv.ParseInt(string(m["count"]), 10, 64)
			if foreign || withoutSigner && engine != run || !logs.Identifier(engine) || err != nil {
				return stats, identityError(node, who)
			}
			stats.Dropped += count
			continue
		}
		_ = json.Unmarshal(m["t_wall"], &wall)
		seq, e1 := strconv.ParseUint(string(m["seq"]), 10, 64)
		mono, e2 := strconv.ParseUint(string(m["t_mono_ns"]), 10, 63)
		if foreign || !logs.Identifier(engine) || e1 != nil || e2 != nil {
			return stats, identityError(node, who)
		}
		var kind event.Kind
		_ = json.Unmarshal(m["kind"], &kind)
		var producer string
		_ = json.Unmarshal(m["src"], &producer)
		if producer == event.AppSrc && event.IsNodeKind(kind) {
			// An application does not write the node's own kinds. Such a record
			// opens or stops no run; its sequence number stays a gap of the next
			// record, as for every malformed record.
			stats.Malformed++
			continue
		}
		if withoutSigner && kind == event.NodeStart && bytes.Equal(bytes.TrimSpace(m["validator"]), []byte("true")) {
			return stats, identityError(node, who)
		}
		if run != "" || withoutSigner {
			if engine != run {
				if seq != 0 || kind != event.NodeStart || seenRuns[engine] {
					return stats, errors.New("event source run or sequence order is invalid")
				}
				lastMono = mono
			} else if seq <= lastSeq {
				return stats, errors.New("event source run or sequence order is invalid")
			}
			if engine == run && seq != lastSeq+1 {
				stats.SequenceGaps++
			}
			if mono < lastMono {
				stats.MonotonicRegressions++
			}
		} else if seq != 0 {
			stats.SequenceGaps++
		}
		started := engine != run
		run, unsigned = engine, withoutSigner
		seenRuns[engine] = true
		lastSeq = seq
		lastMono = mono
		t, err := time.Parse(time.RFC3339Nano, wall)
		if err != nil {
			return stats, errors.New("event wall timestamp is invalid")
		}
		if !previous.IsZero() && t.Before(previous) {
			stats.ClockRegressions++
		}
		previous = t
		if unsigned {
			if started {
				stats.RunsWithoutSigner = append(stats.RunsWithoutSigner, logs.RunWithoutSigner{Run: run, FirstLine: stats.Lines})
				earliest, latest = t, t
			}
			// The wall clock can step back within the run.
			if t.Before(earliest) {
				earliest = t
			}
			if t.After(latest) {
				latest = t
			}
			r := &stats.RunsWithoutSigner[len(stats.RunsWithoutSigner)-1]
			r.LastLine, r.Stopped = stats.Lines, kind == event.NodeStop
			r.From, r.To = earliest.UTC().Format(time.RFC3339Nano), latest.UTC().Format(time.RFC3339Nano)
		}
		var view *event.View
		if m["view"] != nil {
			_ = json.Unmarshal(m["view"], &view)
		}
		fields := Metadata(m)
		if view == nil && kind == event.NewHead {
			number, _ := fields["number"].(string)
			round, _ := fields["round"].(string)
			if number != "" && round != "" {
				view = &event.View{Seq: number, Round: round}
			}
		}
		monoText := strconv.FormatUint(mono, 10)
		e := logs.Event{Record: event.Record{Kind: kind, View: view, Src: "event", Fields: fields}, Mono: &monoText, Node: node, Input: input, Run: engine, Wall: t.UTC().Format(time.RFC3339Nano), Line: stats.Lines, Level: "event", Profile: Profile, WithoutSigner: unsigned}
		if err = emit(e); err != nil {
			return stats, err
		}
		stats.Events++
		if stats.FirstWall == "" {
			stats.FirstWall = e.Wall
		}
		stats.LastWall = e.Wall
	}
	if sc.Err() != nil {
		return stats, errors.New("event read failed or line exceeds 4MiB")
	}
	stats.SHA256 = hex.EncodeToString(h.Sum(nil))
	return stats, nil
}

// observationUnavailable reports whether m is the HEALTH record of a node that
// cannot check or build blocks any more. The core writes this condition, but
// the schema does not list it; the rest of the record must follow the schema.
// Only a HEALTH record is valid with the listed condition that stands in.
func observationUnavailable(check *schema.Schema, m map[string]json.RawMessage) bool {
	var what string
	if json.Unmarshal(m["what"], &what) != nil || what != "observation_unavailable" {
		return false
	}
	listed := maps.Clone(m)
	listed["what"] = json.RawMessage(`"consensus_halted"`)
	raw, err := json.Marshal(listed)
	return err == nil && check.Validate(raw) == nil
}

// identityError says which node to declare for an input that is declared with
// the zero address but has the records of a node with a signer.
func identityError(node, who string) error {
	if node == noSigner && who != noSigner && who != "" {
		return fmt.Errorf("event source has records of a node with a signer: declare %s as the node of this input, which then also accepts its runs without a signer", who)
	}
	return errors.New("event source identity or numeric clock is invalid")
}
func object(raw []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return nil, errors.New("invalid event object")
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		t, err = d.Token()
		if err != nil {
			return nil, err
		}
		k, ok := t.(string)
		if !ok || m[k] != nil {
			return nil, errors.New("duplicate event key")
		}
		var b json.RawMessage
		if err = d.Decode(&b); err != nil {
			return nil, err
		}
		m[k] = b
	}
	if _, err = d.Token(); err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("trailing event data")
	}
	return m, nil
}

// Metadata is reapplied at persistence, independently of schema validation.
// Nested values, payload, data, arbitrary error text and unknown fields are absent.
func Metadata(m map[string]json.RawMessage) map[string]any {
	out := logs.Metadata(m)
	var kind event.Kind
	_ = json.Unmarshal(m["kind"], &kind)
	if kind == "SIM_SEALING_STAGE" {
		sealingStageMetadata(m, out)
	}
	if kind == event.BuildHandover || kind == event.BuildStarted || kind == event.BuildFinished {
		var id string
		if json.Unmarshal(m["build_id"], &id) == nil && len(id) <= 26 && strings.HasPrefix(id, "build-") {
			n, err := strconv.ParseUint(strings.TrimPrefix(id, "build-"), 10, 64)
			if err == nil && n > 0 && id == "build-"+strconv.FormatUint(n, 10) {
				out["build_id"] = id
			}
		}
		var status string
		if kind == event.BuildFinished && json.Unmarshal(m["status"], &status) == nil {
			switch status {
			case "submitted", "replaced", "height_left", "stopped", "unavailable", "head_changed", "failed":
				out["status"] = status
			}
		}
	}
	if kind == event.StateChange {
		for _, k := range []string{"from", "to"} {
			var s string
			if json.Unmarshal(m[k], &s) == nil && (s == "AcceptRequest" || s == "Preprepared" || s == "Prepared" || s == "Committed") {
				out[k] = s
			}
		}
	}
	for _, k := range []string{"seq", "step", "count", "row", "gen", "engine_run", "deadline_mono_ns", "duration_ms", "requested_round", "wait_ms", "wait_ns"} {
		raw := m[k]
		if len(raw) == 0 {
			continue
		}
		var text string
		if json.Unmarshal(raw, &text) != nil {
			text = string(raw)
		}
		v, err := strconv.ParseUint(text, 10, 64)
		if err == nil {
			out[k] = strconv.FormatUint(v, 10)
		}
	}
	// Flatten only the schema-defined sign floor, including the already-flat
	// form when metadata is reapplied at persistence. No arbitrary nested map
	// crosses this boundary.
	if kind == event.NodeStart {
		// Retain only declaration presence until an explicit runtime model can
		// interpret it. Reapplication must not erase this refusal boundary.
		if _, exists := m["write_queue_model"]; exists {
			out["write_queue_model"] = "declared"
		}
		applicationPolicyMetadata(m, out)
		transportCacheMetadata(m, out)
		if bytes.Equal(bytes.TrimSpace(m["sign_floor"]), []byte("null")) {
			out["sign_floor_state"] = "none"
		} else {
			var state string
			if json.Unmarshal(m["sign_floor_state"], &state) == nil && state == "none" {
				out["sign_floor_state"] = state
			}
		}
		var validator bool
		if json.Unmarshal(m["validator"], &validator) == nil {
			out["validator"] = validator
		}
		var floor struct {
			Height string `json:"height"`
			Status string `json:"status"`
		}
		_ = json.Unmarshal(m["sign_floor"], &floor)
		if floor.Height == "" {
			_ = json.Unmarshal(m["sign_floor_height"], &floor.Height)
			_ = json.Unmarshal(m["sign_floor_status"], &floor.Status)
		}
		if len(floor.Height) > 156 {
			floor.Height = ""
		}
		if n, ok := new(big.Int).SetString(floor.Height, 10); len(floor.Height) <= 156 && ok && n.Sign() >= 0 && n.String() == floor.Height && (floor.Status == "set" || floor.Status == "kept" || floor.Status == "cleared") {
			out["sign_floor_height"], out["sign_floor_status"] = floor.Height, floor.Status
		}
		// A node without a signer may start while its application is behind
		// the write-ahead log. Keep both heights, also in their flat form.
		var behind struct {
			Head       string `json:"head"`
			WALLastEnd string `json:"wal_last_end"`
		}
		if len(m["app_behind"]) > 0 {
			_ = json.Unmarshal(m["app_behind"], &behind)
		} else {
			_ = json.Unmarshal(m["app_behind_head"], &behind.Head)
			_ = json.Unmarshal(m["app_behind_wal_last_end"], &behind.WALLastEnd)
		}
		if fullHeight(behind.Head) && fullHeight(behind.WALLastEnd) {
			out["app_behind_head"], out["app_behind_wal_last_end"] = behind.Head, behind.WALLastEnd
		}
	}
	if kind == event.EngineStart {
		// Preserve policy separately from the observed result. False replayed
		// with an empty WAL never proves that replay was disabled.
		var replay map[string]json.RawMessage
		_ = json.Unmarshal(m["replay"], &replay)
		for original, flat := range map[string]string{"enabled": "wal_replay_enabled", "available": "wal_available", "replayed": "wal_replayed"} {
			raw := replay[original]
			if len(raw) == 0 {
				raw = m[flat]
			}
			var value bool
			if bytes.Equal(bytes.TrimSpace(raw), []byte("true")) || bytes.Equal(bytes.TrimSpace(raw), []byte("false")) {
				if json.Unmarshal(raw, &value) == nil {
					out[flat] = value
				}
			}
		}
		raw := replay["records"]
		if len(raw) == 0 {
			raw = m["wal_replay_records"]
		}
		var records string
		if json.Unmarshal(raw, &records) != nil {
			records = string(raw)
		}
		if n, err := strconv.ParseUint(records, 10, 64); err == nil {
			out["wal_replay_records"] = strconv.FormatUint(n, 10)
		}
		raw = replay["stopped"]
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			out["wal_replay_status"] = "complete"
		} else if len(raw) > 0 {
			var text string
			if json.Unmarshal(raw, &text) == nil && text != "" {
				out["wal_replay_status"] = "stopped"
			}
		}
		if out["wal_replay_status"] == nil {
			var status string
			if json.Unmarshal(m["wal_replay_status"], &status) == nil && (status == "complete" || status == "stopped") {
				out["wal_replay_status"] = status
			}
		}
	}
	if kind == event.Health {
		// HEALTH and QUORUM use different schema-defined values of what.
		// Keep operator conditions only for native HEALTH records.
		var what string
		_ = json.Unmarshal(m["what"], &what)
		delete(out, "what")
		switch what {
		case "head_mismatch", "peer_inbound_overflow", "peer_inbound_disconnect", "privval_refusal", "sign_floor_skip",
			"snapshot_missing_at_preprepare", "snapshot_missing_at_local_reproposal", "snapshot_missing_at_head", "consensus_halted", "disconnect", "same_block_transitions", "future_proposal_wait_exceeded", "epoch_candidates_excluded", "observation_unavailable":
			out["what"] = what
		}
		var height string
		_ = json.Unmarshal(m["h"], &height)
		if len(height) > 156 {
			height = ""
		}
		if n, ok := new(big.Int).SetString(height, 10); ok && n.Sign() >= 0 && n.String() == height && len(height) <= 156 {
			out["h"] = height
		}
		if what == "future_proposal_wait_exceeded" {
			futureWaitMetadata(m, out)
		}
		if what == "same_block_transitions" {
			sameBlockTransitionMetadata(m, out)
		}
	}
	var round string
	if json.Unmarshal(m["requested_round"], &round) == nil && len(round) <= 156 {
		if n, ok := new(big.Int).SetString(round, 10); ok && n.Sign() >= 0 && n.String() == round {
			out["requested_round"] = round
		}
	}
	for _, k := range []string{"is_proposer", "stale", "ok"} {
		var b bool
		if json.Unmarshal(m[k], &b) == nil {
			out[k] = b
		}
	}
	var op string
	if json.Unmarshal(m["op"], &op) == nil && (op == "push" || op == "pop" || op == "drop" || op == "replay") {
		out["op"] = op
	}
	if kind == event.Backlog {
		// A drop's reason tells whether the message had entered the backlog:
		// own, duplicate and full drops never did. Only schema values cross.
		var reason string
		if json.Unmarshal(m["reason"], &reason) == nil {
			switch reason {
			case "own", "duplicate", "full", "not_member", "OLD", "INVALID", "TOO_FAR":
				out["reason"] = reason
			}
		}
	}
	return out
}

// fullHeight reports whether s is a height in its exact decimal form.
func fullHeight(s string) bool {
	if len(s) > 156 {
		return false
	}
	n, ok := new(big.Int).SetString(s, 10)
	return ok && n.Sign() >= 0 && n.String() == s
}

// Derive only bounded numbers from the startup warning's fixed format. The
// original reason is never retained, including when it contains private text.
func sameBlockTransitionMetadata(m map[string]json.RawMessage, out map[string]any) {
	var reason string
	if json.Unmarshal(m["reason"], &reason) != nil || len(reason) > 256 {
		return
	}
	body, ok := strings.CutSuffix(reason, " retain their configured application order")
	if !ok {
		return
	}
	count, height, ok := strings.Cut(body, " transitions at block ")
	if !ok || len(count) > 20 || len(height) > 156 {
		return
	}
	n, err := strconv.ParseUint(count, 10, 64)
	h, valid := new(big.Int).SetString(height, 10)
	if err != nil || n < 2 || strconv.FormatUint(n, 10) != count || !valid || h.Sign() < 0 || h.String() != height {
		return
	}
	// A conflicting explicit field must not be combined with derived context.
	for field, value := range map[string]string{"count": count, "h": height} {
		if len(m[field]) != 0 && out[field] != value {
			delete(out, "count")
			delete(out, "h")
			return
		}
	}
	out["count"], out["h"] = count, height
}

// Preserve only the native wait policy's closed origin and exact positive
// duration strings. The generic number normalization is not its contract.
func futureWaitMetadata(m map[string]json.RawMessage, out map[string]any) {
	delete(out, "wait_ns")
	var origin string
	if json.Unmarshal(m["proposal_origin"], &origin) == nil && (origin == "preprepare" || origin == "local_reproposal") {
		out["proposal_origin"] = origin
	}
	for _, key := range []string{"wait_ns", "limit_ns"} {
		var text string
		if json.Unmarshal(m[key], &text) != nil {
			continue
		}
		value, err := strconv.ParseInt(text, 10, 64)
		if err == nil && value > 0 && strconv.FormatInt(value, 10) == text {
			out[key] = text
		}
	}
}
