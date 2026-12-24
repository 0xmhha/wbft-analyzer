package observe

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestImprovementSourceMetadata(t *testing.T) {
	for _, source := range []string{"profile", "node", "app", "chain"} {
		t.Run(source, func(t *testing.T) {
			a := fixture()
			var envelope map[string]json.RawMessage
			if err := json.Unmarshal(a.Replies[0].Response, &envelope); err != nil {
				t.Fatal(err)
			}
			var info map[string]any
			if err := json.Unmarshal(envelope["result"], &info); err != nil {
				t.Fatal(err)
			}
			info["improvements"] = []map[string]string{{"name": "example-rule", "source": source}}
			info["ruleActivations"] = map[string]string{"example-rule": "8"}
			a.Replies[0] = reply("wbft_nodeInfo", []string{}, info)
			snapshot, err := Normalize(a)
			if err != nil {
				t.Fatalf("supported source rejected: %v", err)
			}
			if len(snapshot.Node.Improvements) != 1 || snapshot.Node.Improvements[0].Name != "example-rule" || snapshot.Node.Improvements[0].Source != source {
				t.Fatal("node metadata source changed", snapshot.Node.Improvements)
			}
			var retained struct {
				Improvements []struct {
					Name   string `json:"name"`
					Source string `json:"source"`
				} `json:"improvements"`
			}
			if err := json.Unmarshal(snapshot.Calls[0].Data, &retained); err != nil {
				t.Fatal(err)
			}
			if len(retained.Improvements) != 1 || retained.Improvements[0].Source != source {
				t.Fatal("original call source changed", retained)
			}
		})
	}
	for _, source := range []string{"", "other", "CHAIN", "profile/chain"} {
		a := fixture()
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(a.Replies[0].Response, &envelope); err != nil {
			t.Fatal(err)
		}
		var info map[string]any
		if err := json.Unmarshal(envelope["result"], &info); err != nil {
			t.Fatal(err)
		}
		info["improvements"] = []map[string]string{{"name": "example-rule", "source": source}}
		a.Replies[0] = reply("wbft_nodeInfo", []string{}, info)
		if _, err := Normalize(a); err == nil {
			t.Fatalf("unknown source %q accepted", source)
		}
	}
}

// A node reports an explicitly enabled core improvement with source "node".
func TestNodeSourceImprovementIsAccepted(t *testing.T) {
	a := fixture()
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(a.Replies[0].Response, &envelope); err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	if err := json.Unmarshal(envelope["result"], &info); err != nil {
		t.Fatal(err)
	}
	info["improvements"] = []map[string]string{{"name": "drop_legacy_inbound", "source": "node"}, {"name": "round_change_retry", "source": "node"}}
	a.Replies[0] = reply("wbft_nodeInfo", []string{}, info)
	snapshot, err := Normalize(a)
	if err != nil {
		t.Fatalf("node-sourced improvement rejected: %v", err)
	}
	got := snapshot.Node.Improvements
	if len(got) != 2 || got[0].Name != "drop_legacy_inbound" || got[0].Source != "node" || got[1].Name != "round_change_retry" || got[1].Source != "node" {
		t.Fatal("node improvement metadata changed", got)
	}
}

// An option that acts in the node and in its application is listed twice,
// once per source. An application without its part leaves the node's entry
// alone. The entries are kept as reported.
func TestImprovementOfNodeAndApplicationIsKeptPerSource(t *testing.T) {
	const name = "limit_first_sync_stop"
	for _, sources := range [][]string{{"node", "app"}, {"node"}, {"app"}} {
		a := fixture()
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(a.Replies[0].Response, &envelope); err != nil {
			t.Fatal(err)
		}
		var info map[string]any
		if err := json.Unmarshal(envelope["result"], &info); err != nil {
			t.Fatal(err)
		}
		reported := []map[string]string{}
		for _, source := range sources {
			reported = append(reported, map[string]string{"name": name, "source": source})
		}
		info["improvements"] = reported
		a.Replies[0] = reply("wbft_nodeInfo", []string{}, info)
		snapshot, err := Normalize(a)
		if err != nil {
			t.Fatalf("sources %q rejected: %v", sources, err)
		}
		got := []string{}
		for _, x := range snapshot.Node.Improvements {
			if x.Name != name {
				t.Errorf("sources %q: unexpected improvement %+v", sources, x)
			}
			got = append(got, x.Source)
		}
		if !slices.Equal(got, sources) {
			t.Errorf("sources %q became %q", sources, got)
		}
	}
}
