package scenariojob

import (
	"path/filepath"
	"testing"
)

// Every relative input of a source declaration is read beside the
// configuration file, including the runtime observation manifest.
func TestRelativeSourcePathsUseConfigurationDirectory(t *testing.T) {
	config := filepath.Join("/srv", "analyzer", "sources.json")
	spec := SourceSpec{Chain: "chain.rlp", Events: "events.json", TransportManifest: "transport.json", RuntimeManifest: "runtime.json"}
	resolveSourcePaths(&spec, config)
	for name, got := range map[string]string{"chain": spec.Chain, "events": spec.Events, "transport": spec.TransportManifest, "runtime": spec.RuntimeManifest} {
		if filepath.Dir(got) != filepath.Dir(config) {
			t.Error(name, got)
		}
	}
	absolute := SourceSpec{Chain: "/data/chain.rlp"}
	resolveSourcePaths(&absolute, config)
	if absolute.Chain != "/data/chain.rlp" || absolute.RuntimeManifest != "" {
		t.Fatal(absolute)
	}
}
