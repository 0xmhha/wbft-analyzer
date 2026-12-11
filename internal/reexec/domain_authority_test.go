package reexec

import (
	"testing"

	"github.com/0xmhha/wbft/conformance/sim"
	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/consensus/inputlog"
	"github.com/0xmhha/wbft/types"
)

// A chain whose round-change domain rule is active records validator-set
// authorities without any local behavior flag. They are consumed by the
// closed core reader, not taken for missing application answers.
func TestRoundChangeDomainAuthoritiesReplayWithoutLocalFlags(t *testing.T) {
	nodes := make([]sim.NodeSpec, 4)
	for i := range nodes {
		nodes[i] = sim.NodeSpec{Options: consensus.Options{Improvements: consensus.RestartSafety}, Profile: "compat", ReplayWAL: true}
	}
	params := sim.Params{RuleActivations: map[types.RuleName]string{types.RoundChangeDomainRule: "1"}}
	prepared, chain, genesis := simulationInputWithParams(t, nodes, params)
	plan, err := Inspect(t.Context(), prepared, chain, "8282", genesis, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range plan.Heights {
		if row.Status != "complete" {
			t.Fatal("recorded authority became an application-answer gap", row)
		}
	}
	for _, answer := range plan.Answers {
		if answer.Source.Kind == int(inputlog.EnvValidatorsAt) {
			t.Fatal("authority escaped into application answer pool")
		}
	}
	h := testHelper(t, "core")
	steps := 0
	result, err := Execute(t.Context(), plan, h, func(step Step) error {
		steps++
		if step.Class != "match" {
			t.Error("domain authority replay diverged", step)
		}
		return nil
	})
	if err != nil || steps == 0 || result.Mismatches != 0 {
		t.Fatal(result, err)
	}
}
