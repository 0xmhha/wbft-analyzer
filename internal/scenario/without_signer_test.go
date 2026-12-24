package scenario

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
)

// A run without a signer is read, but no runtime model describes it: a
// simulated restart would sign.
func TestRunWithoutSignerHasNoRuntimeModel(t *testing.T) {
	const node = "0x0fd1eba2ecc6005c468232eb89856ee82accf120"
	raw, err := os.ReadFile("../source/events/testdata/signer-recovery.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	in, err := InspectEvents(context.Background(), Input{ID: "events", Node: node, Kind: "events", SHA256: hex.EncodeToString(sum[:])}, bytes.NewReader(raw))
	if err != nil || len(in.Records) != 46 {
		t.Fatal(len(in.Records), err)
	}
	origin := time.Date(2023, 11, 14, 22, 13, 20, 0, time.UTC)
	if got, err := FitRuntime(node, "events", in.Records, origin); err == nil || !strings.Contains(err.Error(), "without a signer") {
		t.Errorf("%+v, %v", got, err)
	}
	signed := []logs.Event{}
	for _, r := range in.Records {
		if !r.WithoutSigner {
			signed = append(signed, r)
		}
	}
	if got, err := FitRuntime(node, "events", signed, origin); err != nil || got.Starts != 2 {
		t.Errorf("runs with the signer: %+v, %v", got, err)
	}

	at := func(ms int) time.Time { return origin.Add(time.Duration(ms) * time.Millisecond) }
	if _, _, err := nativeWindow(node, at(4000), at(5000), []EventInput{in}); err != nil {
		t.Errorf("window of the last run: %v", err)
	}
	if _, _, err := nativeWindow(node, at(3000), at(4000), []EventInput{in}); err == nil {
		t.Error("a run without a signer became the window of a validator")
	}
}
