package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"math/big"
	"os"
	"os/signal"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/0xmhha/wbft-analyzer/internal/source/rpc"
	"github.com/0xmhha/wbft-analyzer/internal/source/statewitness"
	"github.com/ethereum/go-ethereum/common"
)

const captureStateWitnessUsage = `Usage:
  wbft-analyzer capture state-witness --rpc URL [--compare-rpc URL] [--rate R]
      --contract ADDR --heights H1,H2,... --root DIR --config FILE [--node ADDR] --out DIR
  wbft-analyzer capture state-witness --manifest-only --contract ADDR --heights H1,H2,...
      --root DIR --config FILE --blocks DIR --node ADDR --out DIR --manifest FILE

The first form reads the validator contract's eth_getProof at each height of
an archive node until the requested key set is exactly the set that the
reviewed layout reads, and writes the last request and the node's response
bytes to DIR/<height>.req.json and .res.json. Every response is verified
under the stateRoot of eth_getBlockByNumber first. --compare-rpc sends the
same final request to a second implementation, which must return the same
result after hex normalization. --node, when given, must be the address that
wbft_nodeInfo reports.

The second form uses no RPC. It writes a
wbft-execution-state-witness-input/1 manifest for the proofs and the block
files DIR/%012d.rlp (block 0 is the genesis block), and checks it with the
reader of "ingest state-witness": each proof again under its block file's
state root.

Heights are decimal; repeated heights are captured once. --config, --out and
--blocks are relative to --root. Existing files are never replaced.

Exit codes: 0 written, 64 usage error or an output exists, 65 a source is
refused, 69 an RPC endpoint is unavailable, 70 an output could not be written.
`

func runCaptureStateWitness(args []string, stdout, stderr io.Writer) int {
	set := flag.NewFlagSet("capture state-witness", flag.ContinueOnError)
	// Flag errors can contain supplied credentials or arbitrary input.
	set.SetOutput(io.Discard)
	url := set.String("rpc", "", "archive node JSON-RPC URL (not persisted)")
	compareURL := set.String("compare-rpc", "", "second implementation's JSON-RPC URL (not persisted)")
	rate := set.Float64("rate", 2, "RPC requests/second per endpoint, at most 5")
	contractFlag := set.String("contract", "", "configured validator contract address")
	heightsFlag := set.String("heights", "", "comma-separated decimal block numbers")
	rootFlag := set.String("root", "", "directory that holds every manifest source")
	config := set.String("config", "", "chain configuration or genesis JSON, relative to --root")
	nodeFlag := set.String("node", "", "declared source node address")
	out := set.String("out", "", "proof directory, relative to --root")
	manifestOnly := set.Bool("manifest-only", false, "write the manifest from existing proofs and block files")
	blocks := set.String("blocks", "", "block file directory, relative to --root")
	manifestFlag := set.String("manifest", "", "manifest file to create")
	if err := set.Parse(args); err != nil {
		if err == flag.ErrHelp {
			fmt.Fprint(stderr, captureStateWitnessUsage)
			set.SetOutput(stderr)
			set.PrintDefaults()
			return exitOK
		}
		fmt.Fprintln(stderr, "invalid state-witness capture arguments")
		return exitUsage
	}
	relative := func(p string) bool { return iofs.ValidPath(p) && p != "." }
	contract, contractOK := addressFlag(*contractFlag)
	heights, heightsOK := witnessHeights(*heightsFlag)
	_, nodeOK := addressFlag(*nodeFlag)
	valid := set.NArg() == 0 && contractOK && heightsOK && *rootFlag != "" && relative(*config) && relative(*out)
	if *manifestOnly {
		valid = valid && *url == "" && *compareURL == "" && relative(*blocks) && nodeOK && *manifestFlag != ""
	} else {
		valid = valid && *url != "" && *blocks == "" && *manifestFlag == "" && (*nodeFlag == "" || nodeOK)
	}
	if !valid {
		fmt.Fprintln(stderr, "invalid state-witness capture selection")
		return exitUsage
	}
	root, err := os.OpenRoot(*rootFlag)
	if err != nil {
		fmt.Fprintln(stderr, "state-witness source directory unavailable")
		return exitUsage
	}
	defer root.Close()
	configRaw, err := root.ReadFile(*config)
	if err != nil {
		fmt.Fprintln(stderr, "state-witness configuration unavailable")
		return exitDataErr
	}
	cfg, err := statewitness.ParseAuthorityConfig(configRaw)
	if err != nil {
		fmt.Fprintln(stderr, "unsupported state-witness configuration")
		return exitDataErr
	}
	for _, h := range heights {
		if configured, err := cfg.ContractAt(new(big.Int).SetUint64(h)); err != nil || configured != contract {
			fmt.Fprintf(stderr, "height %d: the contract is not the configured validator contract\n", h)
			return exitDataErr
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *manifestOnly {
		return writeWitnessManifest(ctx, root, cfgSources{config: *config, blocks: *blocks, out: *out}, strings.ToLower(*nodeFlag), heights, *manifestFlag, stdout, stderr)
	}
	return captureWitnessProofs(ctx, root, witnessEndpoints{url: *url, compare: *compareURL, rate: *rate}, contract, strings.ToLower(*nodeFlag), heights, *out, stdout, stderr)
}

type witnessEndpoints struct {
	url, compare string
	rate         float64
}

type cfgSources struct{ config, blocks, out string }

func proofNames(out string, h uint64) (string, string) {
	base := path.Join(out, strconv.FormatUint(h, 10))
	return base + ".req.json", base + ".res.json"
}

type capturedWitness struct {
	Index    string `json:"index"`
	Rounds   int    `json:"rounds"`
	Slots    int    `json:"slots"`
	Count    int    `json:"candidates"`
	Without  int    `json:"without_keys"`
	Request  string `json:"request_sha256"`
	Response string `json:"response_sha256"`
	Compared bool   `json:"compared"`
}

func captureWitnessProofs(ctx context.Context, root *os.Root, endpoints witnessEndpoints, contract common.Address, node string, heights []uint64, out string, stdout, stderr io.Writer) int {
	for _, h := range heights {
		request, response := proofNames(out, h)
		for _, name := range []string{request, response} {
			if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintln(stderr, "state-witness proof output already exists")
				return exitUsage
			}
		}
	}
	client, err := rpc.New(endpoints.url, endpoints.rate)
	if err != nil {
		fmt.Fprintln(stderr, "invalid state-witness RPC rate")
		return exitUsage
	}
	var compare *rpc.Client
	if endpoints.compare != "" {
		if compare, err = rpc.New(endpoints.compare, endpoints.rate); err != nil {
			fmt.Fprintln(stderr, "invalid state-witness RPC rate")
			return exitUsage
		}
	}
	// failed reports an RPC failure without its endpoint or message.
	failed := func(what string, err error) int {
		var rpcErr *rpc.Error
		if errors.As(err, &rpcErr) || isWitnessSourceError(err) {
			fmt.Fprintf(stderr, "%s is refused\n", what)
			return exitDataErr
		}
		fmt.Fprintf(stderr, "%s is unavailable\n", what)
		return exitUnavailable
	}
	if node != "" {
		var info struct {
			Address string `json:"address"`
		}
		if err := client.Call(ctx, &info, "wbft_nodeInfo"); err != nil {
			return failed("the node identity", err)
		}
		if !strings.EqualFold(info.Address, node) {
			fmt.Fprintln(stderr, "the RPC node is not the declared --node")
			return exitDataErr
		}
	}
	captures := make([]statewitness.ProofCapture, 0, len(heights))
	summary := make([]capturedWitness, 0, len(heights))
	for _, h := range heights {
		what := fmt.Sprintf("height %d", h)
		tag := "0x" + strconv.FormatUint(h, 16)
		var block *struct {
			Number    string `json:"number"`
			StateRoot string `json:"stateRoot"`
		}
		if err := client.Call(ctx, &block, "eth_getBlockByNumber", tag, false); err != nil {
			return failed(what+": the block", err)
		}
		stateRoot, rootOK := hash32(blockRoot(block))
		if block == nil || block.Number != tag || !rootOK {
			fmt.Fprintf(stderr, "%s: the node has no block with a state root\n", what)
			return exitDataErr
		}
		capture, err := statewitness.CaptureProof(ctx, client, contract, h, stateRoot)
		if err != nil {
			return failed(what+": the validator-state proof", err)
		}
		point := capturedWitness{Index: strconv.FormatUint(h, 10), Rounds: capture.Rounds, Slots: capture.State.Slots, Count: len(capture.State.Candidates),
			Without: len(capture.State.WithoutKeys), Request: sha256Hex(capture.Request), Response: sha256Hex(capture.Response)}
		if compare != nil {
			other, err := compare.Post(ctx, capture.Request)
			if err != nil {
				return failed(what+": the second implementation's proof", err)
			}
			if _, err := statewitness.VerifyRPC(capture.Request, other, new(big.Int).SetUint64(h), contract, stateRoot); err != nil || !statewitness.SameProof(capture.Response, other) {
				fmt.Fprintf(stderr, "%s: the second implementation returned a different proof\n", what)
				return exitDataErr
			}
			point.Compared = true
		}
		captures = append(captures, capture)
		summary = append(summary, point)
	}
	if err := root.MkdirAll(out, 0o755); err != nil {
		fmt.Fprintln(stderr, "state-witness proof directory could not be created")
		return exitInternal
	}
	written := []string{}
	for i, h := range heights {
		request, response := proofNames(out, h)
		for _, file := range []struct {
			name string
			data []byte
		}{{request, captures[i].Request}, {response, captures[i].Response}} {
			if err := createFile(root, file.name, file.data); err != nil {
				for _, name := range written {
					_ = root.Remove(name)
				}
				fmt.Fprintln(stderr, "state-witness proof could not be written")
				return exitInternal
			}
			written = append(written, file.name)
		}
	}
	if json.NewEncoder(stdout).Encode(map[string]any{"points": summary}) != nil {
		fmt.Fprintln(stderr, "state-witness capture result could not be written")
		return exitInternal
	}
	return exitOK
}

func blockRoot(block *struct {
	Number    string `json:"number"`
	StateRoot string `json:"stateRoot"`
}) string {
	if block == nil {
		return ""
	}
	return block.StateRoot
}

type manifestPoint struct {
	Index     string `json:"index"`
	BlockHash string `json:"block_hash"`
	Count     int    `json:"candidates"`
	Without   int    `json:"without_keys"`
	EpochKeys string `json:"epoch_keys"`
}

func writeWitnessManifest(ctx context.Context, root *os.Root, sources cfgSources, node string, heights []uint64, manifestPath string, stdout, stderr io.Writer) int {
	if _, err := os.Lstat(manifestPath); !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "state-witness manifest output already exists")
		return exitUsage
	}
	input := func(name string) (statewitness.FileInput, error) {
		raw, err := root.ReadFile(name)
		if err != nil {
			return statewitness.FileInput{}, err
		}
		return statewitness.FileInput{Path: name, SHA256: sha256Hex(raw)}, nil
	}
	blockFile := func(h uint64) string { return path.Join(sources.blocks, fmt.Sprintf("%012d.rlp", h)) }
	config, err := input(sources.config)
	if err != nil {
		fmt.Fprintln(stderr, "state-witness configuration unavailable")
		return exitDataErr
	}
	genesis, err := input(blockFile(0))
	if err != nil {
		fmt.Fprintln(stderr, "state-witness genesis block file unavailable")
		return exitDataErr
	}
	manifest := statewitness.Manifest{Format: statewitness.InputFormat, Node: node, Config: config, Genesis: statewitness.HeaderInput{Kind: "block_rlp", File: genesis}, Points: []statewitness.PointInput{}}
	for _, h := range heights {
		block, e1 := input(blockFile(h))
		requestName, responseName := proofNames(sources.out, h)
		request, e2 := input(requestName)
		response, e3 := input(responseName)
		if e1 != nil || e2 != nil || e3 != nil {
			fmt.Fprintf(stderr, "height %d: a block or proof file is unavailable\n", h)
			return exitDataErr
		}
		point := statewitness.PointInput{Index: strconv.FormatUint(h, 10), Block: statewitness.HeaderInput{Kind: "block_rlp", File: block}, Request: request, Response: response}
		// Each point alone first, so that a refusal names its height.
		single := manifest
		single.Points = []statewitness.PointInput{point}
		raw, err := json.Marshal(single)
		if err != nil {
			fmt.Fprintln(stderr, "state-witness manifest could not be encoded")
			return exitInternal
		}
		if _, err := statewitness.Load(ctx, raw, root); err != nil {
			fmt.Fprintf(stderr, "height %d: %v\n", h, err)
			return exitDataErr
		}
		manifest.Points = append(manifest.Points, point)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		fmt.Fprintln(stderr, "state-witness manifest could not be encoded")
		return exitInternal
	}
	raw = append(raw, '\n')
	bundle, err := statewitness.Load(ctx, raw, root)
	if err != nil {
		fmt.Fprintf(stderr, "state-witness manifest refused: %v\n", err)
		return exitDataErr
	}
	file, err := os.OpenFile(manifestPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		fmt.Fprintln(stderr, "state-witness manifest could not be created")
		return exitInternal
	}
	if _, err = file.Write(raw); err != nil {
		_ = file.Close()
		_ = os.Remove(manifestPath)
		fmt.Fprintln(stderr, "state-witness manifest could not be written")
		return exitInternal
	}
	if err = file.Close(); err != nil {
		_ = os.Remove(manifestPath)
		fmt.Fprintln(stderr, "state-witness manifest could not be written")
		return exitInternal
	}
	points := []manifestPoint{}
	for _, p := range bundle.Projection().Points {
		points = append(points, manifestPoint{Index: p.Index, BlockHash: p.BlockHash, Count: len(p.State.Candidates), Without: len(p.State.WithoutKeys), EpochKeys: p.Epoch.Keys})
	}
	result := map[string]any{"format": statewitness.InputFormat, "manifest_sha256": sha256Hex(raw), "points": points}
	if json.NewEncoder(stdout).Encode(result) != nil {
		fmt.Fprintln(stderr, "state-witness manifest result could not be written")
		return exitInternal
	}
	return exitOK
}

func createFile(root *os.Root, name string, data []byte) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err = file.Write(data); err != nil {
		_ = file.Close()
		_ = root.Remove(name)
		return err
	}
	if err = file.Close(); err != nil {
		_ = root.Remove(name)
	}
	return err
}

// isWitnessSourceError reports a refused source, as opposed to a transport
// failure.
func isWitnessSourceError(err error) bool {
	for _, refused := range []error{statewitness.ErrRPC, statewitness.ErrProof, statewitness.ErrLayout, statewitness.ErrValidatorState,
		statewitness.ErrUnstable, statewitness.ErrNodeError, statewitness.ErrSource, statewitness.ErrConfig} {
		if errors.Is(err, refused) {
			return true
		}
	}
	return false
}

// witnessHeights accepts canonical decimal uint64 numbers. Repeats are
// removed, because a manifest names each point once.
func witnessHeights(list string) ([]uint64, bool) {
	if list == "" {
		return nil, false
	}
	seen := map[uint64]bool{}
	out := []uint64{}
	for _, part := range strings.Split(list, ",") {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return nil, false
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, len(out) <= statewitness.MaxWitnessPoints
}

func addressFlag(s string) (common.Address, bool) {
	if len(s) != 42 || !strings.HasPrefix(s, "0x") {
		return common.Address{}, false
	}
	raw, err := hex.DecodeString(s[2:])
	return common.BytesToAddress(raw), err == nil
}

func hash32(s string) (common.Hash, bool) {
	if len(s) != 66 || !strings.HasPrefix(s, "0x") {
		return common.Hash{}, false
	}
	raw, err := hex.DecodeString(s[2:])
	return common.BytesToHash(raw), err == nil
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
