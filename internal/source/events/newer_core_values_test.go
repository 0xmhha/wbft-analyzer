package events

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
)

// TestNewerCoreEventValues: the event values the core added after the
// revision that knew bits 25 to 30 pass the pinned schema. A prefilter
// MSG_OUTCOME may name the receive-failure cache (cached_signature,
// cached_membership), a high-S signature (high_s), a non-canonical
// ROUND-CHANGE (noncanonical) or a code of the earlier protocol (legacy_code),
// and NODE_START may declare the activation of roundChangeDomain.
func TestNewerCoreEventValues(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(string(fixture(t))), "\n")
	const prefilter = 14 // the prefilter duplicate drop
	if !strings.Contains(lines[prefilter], `"reason":"duplicate"`) || !strings.Contains(lines[0], `"kind":"NODE_START"`) {
		t.Fatal("fixture lines moved")
	}
	variants := map[string][]string{}
	for _, reason := range []string{"cached_signature", "cached_membership", "high_s", "noncanonical", "legacy_code"} {
		v := append([]string(nil), lines...)
		v[prefilter] = strings.Replace(v[prefilter], `"reason":"duplicate"`, `"reason":"`+reason+`"`, 1)
		variants["MSG_OUTCOME reason "+reason] = v
	}
	v := append([]string(nil), lines...)
	v[0] = strings.Replace(v[0], `"sign_floor":null`, `"rule_activations":{"roundChangeDomain":"3"},"sign_floor":null`, 1)
	variants["NODE_START rule_activations.roundChangeDomain"] = v
	for name, v := range variants {
		st, err := Read(context.Background(), bytes.NewReader([]byte(strings.Join(v, "\n")+"\n")), "0x24667eecdc879d40c9396d604ef787f341fff494", "e1",
			func(logs.Event) error { return nil })
		if err != nil || st.Malformed != 0 {
			t.Errorf("%s: %d records refused by the pinned schema, %v", name, st.Malformed, err)
		}
	}
}
