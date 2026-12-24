package scenario

import (
	"testing"

	"github.com/0xmhha/wbft/consensus"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/types"
)

// A journal that records one of the local behaviors added after the earlier
// core revision is read when the core of this build knows the bit. The bit
// numbers are the recorded wire values, so the test fixes them here instead
// of taking them from the constants it checks.
func TestRecordedNewerLocalBehaviorBitsAreAccepted(t *testing.T) {
	address := types.Address{1}
	for _, tc := range []struct {
		name string
		bit  uint
	}{
		{"drop_legacy_inbound", 25},
		{"prev_seal_by_parent_hash", 26},
		{"allow_32_byte_vanity", 27},
		{"advance_on_commit_header_failure", 28},
		{"disconnect_invalid_signers", 29},
		{"pause_on_resync", 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := consensus.ParseImprovement(tc.name); !ok || uint(got) != tc.bit {
				t.Errorf("core does not know %s at bit %d", tc.name, tc.bit)
			}
			mask := consensus.RestartSafety | consensus.ImprovementSet(1)<<tc.bit
			directory := t.TempDir()
			writer, err := journal.Open(journal.Options{Dir: directory, Synchronous: true}, journal.Identity{Run: "synthetic-newer-local-options", Self: address, Core: journal.CoreOptions{Self: address, ChainConfig: []byte(`{"chainId":7,"anzeon":{"wbft":{"epochLength":10}}}`), Profile: "compat", Improvements: uint64(mask)}})
			if err != nil {
				t.Fatal(err)
			}
			if err = writer.Close(); err != nil {
				t.Fatal(err)
			}
			node, _, err := InspectNodeOptions(t.Context(), directory, address)
			if err != nil {
				t.Fatal(err)
			}
			if node.Improvements != uint64(mask) || node.Profile != "compat" || node.ProfileEvidence != "recorded" {
				t.Fatal("recorded mask or evidence changed", node)
			}
		})
	}
}

// The four local behaviors added after the core revision that knew bits
// 25 to 30: a journal of a node with any of them is read when the core of
// this build knows the bit.
func TestRecordedLowSCanonicalAndLocalBadBlockBitsAreAccepted(t *testing.T) {
	address := types.Address{1}
	for _, tc := range []struct {
		name string
		bit  uint
	}{
		{"require_low_s_messages", 31},
		{"require_canonical_round_changes", 32},
		{"ignore_local_bad_blocks", 33},
		{"limit_first_sync_stop", 34},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := consensus.ParseImprovement(tc.name); !ok || uint(got) != tc.bit {
				t.Errorf("core does not know %s at bit %d", tc.name, tc.bit)
			}
			mask := consensus.RestartSafety | consensus.ImprovementSet(1)<<tc.bit
			directory := t.TempDir()
			writer, err := journal.Open(journal.Options{Dir: directory, Synchronous: true}, journal.Identity{Run: "synthetic-newer-local-options", Self: address, Core: journal.CoreOptions{Self: address, ChainConfig: []byte(`{"chainId":7,"anzeon":{"wbft":{"epochLength":10}}}`), Profile: "compat", Improvements: uint64(mask)}})
			if err != nil {
				t.Fatal(err)
			}
			if err = writer.Close(); err != nil {
				t.Fatal(err)
			}
			node, _, err := InspectNodeOptions(t.Context(), directory, address)
			if err != nil {
				t.Fatal(err)
			}
			if node.Improvements != uint64(mask) || node.Profile != "compat" || node.ProfileEvidence != "recorded" {
				t.Fatal("recorded mask or evidence changed", node)
			}
		})
	}
}
