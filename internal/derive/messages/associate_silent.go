package messages

import (
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	source "github.com/0xmhha/wbft-analyzer/internal/source/messages"
	"github.com/0xmhha/wbft/observe/event"
)

// ValidatorSets holds the validators that decide a height, by the full
// decimal number of the height. A height that is absent is unknown.
type ValidatorSets map[string][]string

// SilentRun is a node run that both sources hold and that has no stepped
// message outcome in either. A node outside the validator set gets and sends
// no consensus messages, so its run has none. The core still enters every
// round, and the heights of these rounds tell the role of the node. The
// number of records does not: a validator without records lost them.
type SilentRun struct {
	Node       string `json:"node"`
	Run        string `json:"run"`
	Role       string `json:"role"` // not_validator, validator or unknown
	Reason     string `json:"reason"`
	FromHeight string `json:"from_height,omitempty"` // of the rounds that the run entered
	ToHeight   string `json:"to_height,omitempty"`
}

const (
	roleNotValidator = "not_validator"
	roleValidator    = "validator"
	roleUnknown      = "unknown"
)

func enteredHeight(e logs.Event) (string, bool) {
	if e.Record.Src != "event" || e.Record.Kind != event.RoundEnter || e.Record.View == nil || e.ViewInferred {
		return "", false
	}
	return e.Record.View.Seq, e.Record.View.Seq != ""
}

// EnteredHeights returns the heights whose rounds the events enter.
func EnteredHeights(events []logs.Event) []string {
	seen := map[string]bool{}
	for _, e := range events {
		if h, ok := enteredHeight(e); ok {
			seen[h] = true
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// silentRuns names the runs and tells the role of their nodes. Only a proof
// for every entered height, or a start without a signing key, says
// not_validator; anything less stays validator or unknown.
func silentRuns(runs [][2]string, events []logs.Event, sets ValidatorSets) []SilentRun {
	type facts struct {
		keyless, signs, proposer bool
		heights                  map[string]bool
	}
	found := map[[2]string]*facts{}
	for _, k := range runs {
		found[k] = &facts{heights: map[string]bool{}}
	}
	for _, e := range events {
		f := found[[2]string{canonicalNode(e.Node), e.Run}]
		if f == nil || e.Record.Src != "event" {
			continue
		}
		if e.Record.Kind == event.NodeStart {
			signs, ok := e.Record.Fields["validator"].(bool)
			f.keyless, f.signs = f.keyless || ok && !signs, f.signs || signs
		}
		if h, ok := enteredHeight(e); ok {
			f.heights[h] = true
			if proposer, _ := e.Record.Fields["is_proposer"].(bool); proposer {
				f.proposer = true
			}
		}
	}
	out := make([]SilentRun, 0, len(runs))
	for _, k := range runs {
		f := found[k]
		x := SilentRun{Node: k[0], Run: k[1], Role: roleUnknown}
		var from, to *big.Int
		member, missing := false, false
		for h := range f.heights {
			n, ok := new(big.Int).SetString(h, 10)
			if !ok {
				missing = true
				continue
			}
			if from == nil || n.Cmp(from) < 0 {
				from = n
			}
			if to == nil || n.Cmp(to) > 0 {
				to = n
			}
			set := sets[h]
			missing = missing || len(set) == 0
			member = member || slices.ContainsFunc(set, func(a string) bool { return strings.EqualFold(a, k[0]) })
		}
		if from != nil {
			x.FromHeight, x.ToHeight = from.String(), to.String()
		}
		switch {
		case f.proposer:
			x.Role, x.Reason = roleValidator, "proposer"
		case f.keyless && !f.signs:
			x.Role, x.Reason = roleNotValidator, "started_without_signing_key"
		case member:
			x.Role, x.Reason = roleValidator, "in_validator_set"
		case len(f.heights) == 0:
			x.Reason = "no_round_entered"
		case missing:
			x.Reason = "validator_set_unavailable"
		case !strings.HasPrefix(k[0], "0x"):
			x.Reason = "node_address_unavailable"
		default:
			x.Role, x.Reason = roleNotValidator, "outside_validator_sets"
		}
		out = append(out, x)
	}
	return out
}

// WithoutSilentRuns drops the records of the runs whose nodes were proven to
// be outside the validator set, so that a later proof over the same sources
// does not need the validator sets again.
func WithoutSilentRuns(records []source.Record, proof AssociationProof) []source.Record {
	drop := map[[2]string]bool{}
	for _, x := range proof.SilentRuns {
		if x.Role == roleNotValidator {
			drop[[2]string{x.Node, x.Run}] = true
		}
	}
	if len(drop) == 0 {
		return records
	}
	out := make([]source.Record, 0, len(records))
	for _, r := range records {
		if !drop[[2]string{canonicalNode(r.Node), r.Run}] {
			out = append(out, r)
		}
	}
	return out
}

// Refusal says why the proof is not matched, with the first runs that have no
// outcomes although their nodes are not known to be outside the validator set.
func (p AssociationProof) Refusal() string {
	s := fmt.Sprintf("journal/event association is not fully matched: %d matched, %d missing and %d conflicting anchors, %d shared runs without message outcomes", p.MatchedAnchors, p.MissingAnchors, p.ConflictingAnchors, p.UnanchoredRuns)
	named := 0
	for _, x := range p.SilentRuns {
		if x.Role == roleNotValidator {
			continue
		}
		if named++; named > 3 {
			break
		}
		s += fmt.Sprintf("; node %s run %s: %s", x.Node, x.Run, x.Reason)
		if x.FromHeight != "" {
			s += fmt.Sprintf(" (heights %s to %s)", x.FromHeight, x.ToHeight)
		}
	}
	return s
}
