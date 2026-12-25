package events

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/0xmhha/wbft/observe/event/schema"
)

// TestMetadataKeepsEveryValueOfAField: a field that the reader keeps for one
// value of the event schema is kept for all of them. A value that only the
// schema knows would otherwise be dropped without a trace, and the record
// would look like one that never had the field. Any other text is dropped.
func TestMetadataKeepsEveryValueOfAField(t *testing.T) {
	type property struct {
		Ref  string            `json:"$ref"`
		Enum []json.RawMessage `json:"enum"`
	}
	var file struct {
		Defs map[string]json.RawMessage `json:"$defs"`
	}
	if err := json.Unmarshal(schema.File(), &file); err != nil {
		t.Fatal(err)
	}
	timers := 0
	for kind, raw := range file.Defs {
		if kind != strings.ToUpper(kind) {
			continue // not a record kind
		}
		var record struct {
			Properties map[string]property `json:"properties"`
		}
		if err := json.Unmarshal(raw, &record); err != nil {
			t.Fatal(kind, err)
		}
		for field, p := range record.Properties {
			if name, ok := strings.CutPrefix(p.Ref, "#/$defs/"); ok {
				if err := json.Unmarshal(file.Defs[name], &p); err != nil {
					t.Fatal(kind, field, err)
				}
			}
			name, _ := json.Marshal(kind)
			keeps := func(value json.RawMessage) bool {
				_, ok := Metadata(map[string]json.RawMessage{"kind": name, field: value})[field]
				return ok
			}
			var kept, lost []string
			for _, value := range p.Enum {
				if keeps(value) {
					kept = append(kept, string(value))
				} else {
					lost = append(lost, string(value))
				}
			}
			if len(kept) > 0 && len(lost) > 0 {
				t.Errorf("%s.%s keeps %s and drops %s", kind, field, kept, lost)
			}
			if len(p.Enum) > 0 && keeps(json.RawMessage(`"text of the node"`)) {
				t.Errorf("%s.%s keeps a value that the schema does not have", kind, field)
			}
			if field == "timer" && len(kept) > 0 {
				timers++
			}
		}
	}
	if timers != 3 {
		t.Errorf("the timer name is kept in %d kinds of records, want arm, cancel and fire", timers)
	}
}
