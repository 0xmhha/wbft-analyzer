package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/0xmhha/wbft-analyzer/internal/source/governance"
	"github.com/0xmhha/wbft-analyzer/internal/source/rpc"
	"github.com/0xmhha/wbft-analyzer/internal/store"
)

const captureGovernanceUsage = `Usage:
  wbft-analyzer capture governance --rpc URL --from HEX --to HEX [--instance ADDR]...
      [--proposal ADDR:HEX]... [--rate R] --out FILE

Reads the governance requests of "ingest governance --rpc" with the same
scope and writes the archive that "ingest governance --archive" reads: the
exact bytes whose SHA-256 the RPC ingest records as its source digest, with
no trailing newline. The file is read back and normalized before the command
succeeds. Ranges use canonical hex indices and contain at most 1,024 indices.
An existing file is never replaced.

Exit codes: 0 written, 64 usage error, an invalid scope or an existing
output, 65 the source could not be read or does not normalize, 70 the
archive could not be written.
`

func runCaptureGovernance(args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("capture governance", flag.ContinueOnError)
	// Flag errors can contain supplied credentials or arbitrary input.
	set.SetOutput(io.Discard)
	url := set.String("rpc", "", "read-only JSON-RPC URL (not persisted)")
	from := set.String("from", "", "first canonical uint64 hex index")
	to := set.String("to", "", "last canonical uint64 hex index; at most 1024 indices")
	rate := set.Float64("rate", 2, "RPC requests/second, at most 5")
	out := set.String("out", "", "archive file to create")
	var instances, proposals followList
	set.Var(&instances, "instance", "historical state instance address (repeatable)")
	set.Var(&proposals, "proposal", "proposal instance:hex-id; full history (repeatable)")
	if err := set.Parse(args); err != nil {
		if err == flag.ErrHelp {
			fmt.Fprint(stderr, captureGovernanceUsage)
			set.SetOutput(stderr)
			set.PrintDefaults()
			return exitOK
		}
		fmt.Fprintln(stderr, "invalid governance capture arguments")
		return exitUsage
	}
	if set.NArg() != 0 || *url == "" || *out == "" {
		fmt.Fprintln(stderr, "invalid governance capture selection")
		return exitUsage
	}
	keys, ok := proposalScopes(proposals)
	if !ok {
		fmt.Fprintln(stderr, "invalid governance proposal scope")
		return exitUsage
	}
	if _, err := governance.Requests(*from, *to, instances, keys); err != nil {
		fmt.Fprintln(stderr, "invalid governance request scope")
		return exitUsage
	}
	if _, err := os.Lstat(*out); !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "governance archive output already exists")
		return exitUsage
	}
	client, err := rpc.New(*url, *rate)
	if err != nil {
		fmt.Fprintln(stderr, "invalid governance RPC rate")
		return exitUsage
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// The same fetch and encoding as "ingest governance --rpc", so the file
	// digest is the source digest that command records.
	archive, err := governance.Fetch(ctx, client, *from, *to, instances, keys)
	if err != nil {
		fmt.Fprintln(stderr, "governance source could not be read")
		return exitDataErr
	}
	raw, err := json.Marshal(archive)
	if err != nil || len(raw) > governance.MaxBytes {
		fmt.Fprintln(stderr, "governance archive could not be encoded")
		return exitDataErr
	}
	file, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintln(stderr, "governance archive could not be created")
		return exitInternal
	}
	_, err = file.Write(raw)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(*out)
		fmt.Fprintln(stderr, "governance archive could not be written")
		return exitInternal
	}
	// Read the file back as "ingest governance --archive" does.
	loaded, sha, err := governance.Load(*out)
	var snap governance.Snapshot
	if err == nil && sha == sha256Hex(raw) {
		snap, err = governance.Normalize(loaded)
	} else if err == nil {
		err = errors.New("archive digest differs")
	}
	var info store.GovernanceCapture
	if err == nil {
		info, err = store.GovernanceInfo(0, "archive", sha, snap)
	}
	if err != nil {
		_ = os.Remove(*out)
		fmt.Fprintln(stderr, "governance archive could not be read back")
		return exitInternal
	}
	result := map[string]any{"format": governance.Format, "sha256": sha, "bytes": len(raw), "from": snap.From, "to": snap.To,
		"node": snap.Before.Address, "calls": len(snap.Calls), "operations": info.Operations, "faults": info.Faults, "gaps": info.Gaps}
	if json.NewEncoder(stdout).Encode(result) != nil {
		fmt.Fprintln(stderr, "governance capture result could not be written")
		return exitInternal
	}
	return exitOK
}
