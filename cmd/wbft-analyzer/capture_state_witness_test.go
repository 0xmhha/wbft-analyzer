package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/statewitness"
	"github.com/0xmhha/wbft/codec"
	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/0xmhha/wbft/types"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

// The reviewed validator contract runtime and the configured address.
var (
	witnessRuntime  = common.HexToHash("0xb5ce66a9f8c1a08247521c60191f8b11e31e472d8dc26ea163e66de307303dac")
	witnessContract = common.HexToAddress("0x0000000000000000000000000000000000001001")
	witnessNodeAddr = "0x00000000000000000000000000000000000000aa"
)

const witnessConfig = `{"config":{"chainId":7,"anzeon":{"wbft":{},"systemContracts":{"govValidator":{"address":"0x0000000000000000000000000000000000001001","version":"v1"}}}},"alloc":{}}`

type witnessCandidate struct {
	address common.Address
	key     []byte // empty when no key is configured
}

// witnessState is the state of one simulated archive height: an account trie
// holding the validator contract and two unrelated accounts, and the
// contract's storage trie in the reviewed layout.
type witnessState struct {
	root       common.Hash
	accounts   *trie.Trie
	storage    *trie.Trie
	values     map[common.Hash]common.Hash
	account    []byte
	candidates []witnessCandidate
	block      []byte
}

type proofNodes []string

func (p *proofNodes) Put(_ []byte, value []byte) error {
	*p = append(*p, hexutil.Encode(value))
	return nil
}
func (p *proofNodes) Delete([]byte) error { return nil }

func slotOf(base common.Hash, address common.Address) common.Hash {
	return crypto.Keccak256Hash(common.LeftPadBytes(address[:], 32), base[:])
}
func slotPlus(base common.Hash, offset uint64) common.Hash {
	return common.BigToHash(new(big.Int).Add(base.Big(), new(big.Int).SetUint64(offset)))
}

func blsKey(t *testing.T, seed byte) []byte {
	t.Helper()
	raw := make([]byte, 32)
	raw[31] = seed
	sk, err := bls.DeriveSecretKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return sk.PublicKey().Bytes()
}

func newWitnessState(t *testing.T, number uint64, candidates []witnessCandidate, epoch bool) *witnessState {
	t.Helper()
	s := &witnessState{values: map[common.Hash]common.Hash{}, candidates: candidates}
	array, positions, keys := common.HexToHash("0x33"), common.HexToHash("0x34"), common.HexToHash("0x37")
	s.values[array] = common.BigToHash(big.NewInt(int64(len(candidates))))
	data := crypto.Keccak256Hash(array[:])
	for i, c := range candidates {
		s.values[slotPlus(data, uint64(i))] = common.BytesToHash(c.address[:])
		s.values[slotOf(positions, c.address)] = common.BigToHash(big.NewInt(int64(i + 1)))
		if len(c.key) == 0 {
			continue
		}
		head := slotOf(keys, c.address)
		s.values[head] = common.HexToHash("0x61")
		start := crypto.Keccak256Hash(head[:])
		s.values[start] = common.BytesToHash(c.key[:32])
		var tail common.Hash
		copy(tail[:], c.key[32:])
		s.values[slotPlus(start, 1)] = tail
	}
	s.storage = trie.NewEmpty(nil)
	for slot, value := range s.values {
		if value == (common.Hash{}) {
			continue
		}
		encoded, err := rlp.EncodeToBytes(common.TrimLeftZeroes(value[:]))
		if err != nil {
			t.Fatal(err)
		}
		s.storage.MustUpdate(crypto.Keccak256(slot[:]), encoded)
	}
	var err error
	s.account, err = rlp.EncodeToBytes(struct {
		Nonce    uint64
		Balance  *big.Int
		Root     common.Hash
		CodeHash []byte
	}{1, big.NewInt(0), s.storage.Hash(), witnessRuntime[:]})
	if err != nil {
		t.Fatal(err)
	}
	s.accounts = trie.NewEmpty(nil)
	s.accounts.MustUpdate(crypto.Keccak256(witnessContract[:]), s.account)
	for _, other := range []common.Address{common.HexToAddress("0x01"), common.HexToAddress("0x02")} {
		raw, _ := rlp.EncodeToBytes(struct {
			Nonce    uint64
			Balance  *big.Int
			Root     common.Hash
			CodeHash []byte
		}{0, big.NewInt(int64(number + 5)), crypto.Keccak256Hash([]byte{0x80}), crypto.Keccak256(nil)})
		s.accounts.MustUpdate(crypto.Keccak256(other[:]), raw)
	}
	s.root = s.accounts.Hash()
	extra := &types.WBFTExtra{}
	if epoch {
		info := &types.EpochInfo{}
		for i, c := range candidates {
			info.Candidates = append(info.Candidates, types.Candidate{Addr: c.address})
			info.Validators = append(info.Validators, uint32(i))
			info.BLSPublicKeys = append(info.BLSPublicKeys, c.key)
		}
		extra.EpochInfo = info
	}
	header := &types.Header{Number: types.HeightFromUint64(number), Root: s.root, Difficulty: big.NewInt(0)}
	header.Extra, err = codec.EncodeExtra(extra)
	if err != nil {
		t.Fatal(err)
	}
	s.block, err = codec.EncodeBlock(&types.Block{Header: header, Body: types.BodyRaw{rlp.RawValue{0xc0}, rlp.RawValue{0xc0}}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// proof answers eth_getProof as an archive node does: a checksummed account
// address, the requested keys as given and minimal hex quantities.
func (s *witnessState) proof(t *testing.T, keys []string) map[string]any {
	accountProof := proofNodes{}
	if err := s.accounts.Prove(crypto.Keccak256(witnessContract[:]), &accountProof); err != nil {
		t.Error(err)
	}
	storage := []map[string]any{}
	for _, key := range keys {
		slot := common.HexToHash(key)
		nodes := proofNodes{}
		if err := s.storage.Prove(crypto.Keccak256(slot[:]), &nodes); err != nil {
			t.Error(err)
		}
		storage = append(storage, map[string]any{"key": key, "value": hexutil.EncodeBig(s.values[slot].Big()), "proof": nodes})
	}
	return map[string]any{"address": witnessContract.Hex(), "accountProof": accountProof, "balance": "0x0", "codeHash": witnessRuntime.Hex(),
		"nonce": "0x1", "storageHash": s.storage.Hash().Hex(), "storageProof": storage}
}

type witnessNode struct {
	t        *testing.T
	states   map[uint64]*witnessState
	identity string
	proofs   int
	// variant rewrites a proof result before it is sent.
	variant func(map[string]any)
}

func (n *witnessNode) answer(method string, params []json.RawMessage) any {
	tag := func(raw json.RawMessage) (uint64, bool) {
		var text string
		if json.Unmarshal(raw, &text) != nil || !strings.HasPrefix(text, "0x") {
			return 0, false
		}
		v, err := strconv.ParseUint(text[2:], 16, 64)
		return v, err == nil
	}
	switch method {
	case "wbft_nodeInfo":
		return map[string]any{"impl": "wbft", "address": n.identity}
	case "eth_getBlockByNumber":
		number, ok := tag(params[0])
		s := n.states[number]
		if !ok || s == nil {
			return nil
		}
		return map[string]any{"number": hexutil.EncodeUint64(number), "stateRoot": s.root.Hex(), "hash": crypto.Keccak256Hash(s.block).Hex()}
	case "eth_getProof":
		n.proofs++
		var address string
		var keys []string
		number, ok := tag(params[2])
		if json.Unmarshal(params[0], &address) != nil || json.Unmarshal(params[1], &keys) != nil || !ok || n.states[number] == nil ||
			!strings.EqualFold(address, witnessContract.Hex()) {
			return nil
		}
		result := n.states[number].proof(n.t, keys)
		if n.variant != nil {
			n.variant(result)
		}
		return result
	}
	return nil
}

func (n *witnessNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	type call struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	var body json.RawMessage
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		http.Error(w, "invalid", http.StatusBadRequest)
		return
	}
	reply := func(c call) map[string]any {
		return map[string]any{"jsonrpc": "2.0", "id": c.ID, "result": n.answer(c.Method, c.Params)}
	}
	var out any
	if bytes.HasPrefix(bytes.TrimSpace(body), []byte("[")) {
		var calls []call
		if json.Unmarshal(body, &calls) != nil {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		replies := []map[string]any{}
		for _, c := range calls {
			replies = append(replies, reply(c))
		}
		out = replies
	} else {
		var c call
		if json.Unmarshal(body, &c) != nil {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		out = reply(c)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// witnessChain builds heights 10 (one candidate without a key), 20 (an
// epoch block whose keys match the contract) and 30 (an empty set), with
// their block files and the configuration under a new root.
func witnessChain(t *testing.T) (*witnessNode, string) {
	t.Helper()
	a, b, c := common.HexToAddress("0xa1"), common.HexToAddress("0xb2"), common.HexToAddress("0xc3")
	node := &witnessNode{t: t, identity: witnessNodeAddr, states: map[uint64]*witnessState{
		10: newWitnessState(t, 10, []witnessCandidate{{a, blsKey(t, 1)}, {b, nil}}, false),
		20: newWitnessState(t, 20, []witnessCandidate{{a, blsKey(t, 1)}, {b, blsKey(t, 2)}, {c, blsKey(t, 3)}}, true),
		30: newWitnessState(t, 30, nil, false),
	}}
	node.states[0] = newWitnessState(t, 0, nil, false)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "blocks"), 0700); err != nil {
		t.Fatal(err)
	}
	for number, s := range node.states {
		if err := os.WriteFile(filepath.Join(root, "blocks", fmt.Sprintf("%012d.rlp", number)), s.block, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "genesis.json"), []byte(witnessConfig), 0600); err != nil {
		t.Fatal(err)
	}
	return node, root
}

func runCaptureArgs(args ...string) (int, string, string) {
	var out, errout bytes.Buffer
	code := run(append([]string{"capture", "state-witness"}, args...), &out, &errout)
	return code, out.String(), errout.String()
}

// The capture writes, for every distinct height, the request whose key set is
// the exact read set and the node's response bytes. The manifest built from
// those files and the block files is the one the ingest reader accepts, and
// its validator state is the simulated contract's state.
func TestCaptureStateWitnessRoundTrip(t *testing.T) {
	node, root := witnessChain(t)
	primary := httptest.NewServer(node)
	defer primary.Close()
	other := &witnessNode{t: t, states: node.states, identity: "0x00000000000000000000000000000000000000bb",
		variant: func(result map[string]any) {
			// A second implementation may spell hex digits in upper case.
			result["codeHash"] = "0x" + strings.ToUpper(witnessRuntime.Hex()[2:])
			result["address"] = strings.ToLower(witnessContract.Hex())
		}}
	compare := httptest.NewServer(other)
	defer compare.Close()
	heights := "20,10,30,10"
	code, stdout, stderr := runCaptureArgs("--rpc", primary.URL, "--compare-rpc", compare.URL, "--rate", "5", "--contract", witnessContract.Hex(),
		"--heights", heights, "--root", root, "--config", "genesis.json", "--node", witnessNodeAddr, "--out", "proofs")
	if code != exitOK || stderr != "" {
		t.Fatal(code, stdout, stderr)
	}
	var summary struct {
		Points []struct {
			Index    string `json:"index"`
			Rounds   int    `json:"rounds"`
			Slots    int    `json:"slots"`
			Compared bool   `json:"compared"`
		} `json:"points"`
	}
	if err := json.Unmarshal([]byte(stdout), &summary); err != nil || len(summary.Points) != 3 {
		t.Fatal(stdout, err)
	}
	// Rounds read the length, the entries, positions and key heads, and the
	// key words; the last round proves exactly what it requested.
	want := map[string][2]int{"10": {4, 1 + 2*3 + 2}, "20": {4, 1 + 3*5}, "30": {1, 1}}
	for i, p := range summary.Points {
		if p.Index != []string{"10", "20", "30"}[i] || [2]int{p.Rounds, p.Slots} != want[p.Index] || !p.Compared {
			t.Fatal("capture summary differs", stdout)
		}
	}
	if other.proofs != 3 {
		t.Fatal("the second implementation did not receive exactly the final requests", other.proofs)
	}
	request, err := os.ReadFile(filepath.Join(root, "proofs", "30.req.json"))
	if err != nil || string(request) != `{"jsonrpc":"2.0","id":1,"method":"eth_getProof","params":["0x0000000000000000000000000000000000001001",["0x0000000000000000000000000000000000000000000000000000000000000033"],"0x1e"]}` {
		t.Fatalf("request bytes differ: %s %v", request, err)
	}
	manifest := filepath.Join(t.TempDir(), "sw-manifest.json")
	code, stdout, stderr = runCaptureArgs("--manifest-only", "--contract", witnessContract.Hex(), "--heights", heights, "--root", root,
		"--config", "genesis.json", "--blocks", "blocks", "--node", witnessNodeAddr, "--out", "proofs", "--manifest", manifest)
	if code != exitOK || stderr != "" {
		t.Fatal(code, stdout, stderr)
	}
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	bundle, err := statewitness.Load(context.Background(), raw, opened)
	if err != nil {
		t.Fatal("ingest reader refused the captured manifest", err)
	}
	got := bundle.Projection()
	if got.Node != witnessNodeAddr || got.ChainID != "7" || len(got.Points) != 3 {
		t.Fatal("manifest identity differs", got)
	}
	for i, number := range []uint64{10, 20, 30} {
		point, s := got.Points[i], node.states[number]
		if point.Index != strconv.FormatUint(number, 10) || point.State.StateRoot != s.root.Hex() || len(point.State.Candidates) != len(s.candidates) {
			t.Fatal("point differs from the simulated state", point)
		}
		for j, c := range s.candidates {
			sum := sha256.Sum256(c.key)
			if point.State.Candidates[j].Address != strings.ToLower(c.address.Hex()) || point.State.Candidates[j].KeySHA256 != hex.EncodeToString(sum[:]) {
				t.Fatal("candidate differs from the simulated state", point.State.Candidates[j])
			}
		}
		if wantEpoch := map[uint64]string{10: "not_epoch", 20: "matched", 30: "not_epoch"}[number]; point.Epoch.Keys != wantEpoch {
			t.Fatal("epoch key comparison differs", number, point.Epoch.Keys)
		}
	}
	if !strings.Contains(stdout, `"manifest_sha256":"`+sha(raw)+`"`) || !strings.Contains(stdout, `"epoch_keys":"matched"`) {
		t.Fatal("manifest summary differs", stdout)
	}
	// Outputs are never replaced.
	if code, _, _ = runCaptureArgs("--rpc", primary.URL, "--contract", witnessContract.Hex(), "--heights", "10", "--root", root,
		"--config", "genesis.json", "--out", "proofs"); code != exitUsage {
		t.Fatal("existing proof replaced", code)
	}
	if code, _, _ = runCaptureArgs("--manifest-only", "--contract", witnessContract.Hex(), "--heights", heights, "--root", root,
		"--config", "genesis.json", "--blocks", "blocks", "--node", witnessNodeAddr, "--out", "proofs", "--manifest", manifest); code != exitUsage {
		t.Fatal("existing manifest replaced", code)
	}
}

func sha(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// One key more or one key less than the read set is refused, so a manifest is
// never written for an inexact key set.
func TestCaptureStateWitnessRefusesInexactKeySets(t *testing.T) {
	node, root := witnessChain(t)
	server := httptest.NewServer(node)
	defer server.Close()
	if code, stdout, stderr := runCaptureArgs("--rpc", server.URL, "--contract", witnessContract.Hex(), "--heights", "10", "--root", root,
		"--config", "genesis.json", "--out", "proofs"); code != exitOK {
		t.Fatal(code, stdout, stderr)
	}
	original, err := os.ReadFile(filepath.Join(root, "proofs", "10.req.json"))
	if err != nil {
		t.Fatal(err)
	}
	var request struct {
		Params []json.RawMessage `json:"params"`
	}
	var keys []string
	if json.Unmarshal(original, &request) != nil || json.Unmarshal(request.Params[1], &keys) != nil || len(keys) != 9 {
		t.Fatal("captured request differs", string(original))
	}
	for name, altered := range map[string][]string{
		"one key more": append(slices.Clone(keys), common.HexToHash("0xff").Hex()),
		"one key less": keys[:len(keys)-1],
	} {
		t.Run(name, func(t *testing.T) {
			params, _ := json.Marshal(altered)
			body := `{"jsonrpc":"2.0","id":1,"method":"eth_getProof","params":["` + strings.ToLower(witnessContract.Hex()) + `",` + string(params) + `,"0xa"]}`
			response, err := http.Post(server.URL, "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			raw := new(bytes.Buffer)
			_, _ = raw.ReadFrom(response.Body)
			_ = response.Body.Close()
			for name, data := range map[string][]byte{"10.req.json": []byte(body), "10.res.json": raw.Bytes()} {
				if err := os.WriteFile(filepath.Join(root, "proofs", name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			manifest := filepath.Join(t.TempDir(), "sw-manifest.json")
			code, _, stderr := runCaptureArgs("--manifest-only", "--contract", witnessContract.Hex(), "--heights", "10", "--root", root,
				"--config", "genesis.json", "--blocks", "blocks", "--node", witnessNodeAddr, "--out", "proofs", "--manifest", manifest)
			if code != exitDataErr || !strings.Contains(stderr, "height 10") {
				t.Fatal("inexact key set accepted", code, stderr)
			}
			if _, err := os.Stat(manifest); !os.IsNotExist(err) {
				t.Fatal("manifest written for a refused source")
			}
		})
	}
}

func TestCaptureStateWitnessRefusals(t *testing.T) {
	const marker = "synthetic-secret-marker"
	node, root := witnessChain(t)
	server := httptest.NewServer(node)
	defer server.Close()
	base := []string{"--contract", witnessContract.Hex(), "--root", root, "--config", "genesis.json", "--out", "proofs"}
	selection := "invalid state-witness capture selection"
	for name, c := range map[string]struct {
		args []string
		code int
		msg  string // the reason in stderr
	}{
		"no source":                 {[]string{"--heights", "10"}, exitUsage, selection},
		"manifest flags on capture": {[]string{"--rpc", server.URL, "--heights", "10", "--blocks", "blocks"}, exitUsage, selection},
		"source on manifest":        {[]string{"--manifest-only", "--rpc", server.URL, "--heights", "10", "--blocks", "blocks", "--node", witnessNodeAddr, "--manifest", "m.json"}, exitUsage, selection},
		"manifest without node":     {[]string{"--manifest-only", "--heights", "10", "--blocks", "blocks", "--manifest", "m.json"}, exitUsage, selection},
		"noncanonical height":       {[]string{"--rpc", server.URL, "--heights", "010"}, exitUsage, selection},
		"no height":                 {[]string{"--rpc", server.URL, "--heights", ""}, exitUsage, selection},
		"absolute output":           {[]string{"--rpc", server.URL, "--heights", "10", "--out", filepath.Join(root, "proofs")}, exitUsage, selection},
		"escaping config":           {[]string{"--rpc", server.URL, "--heights", "10", "--config", "../genesis.json"}, exitUsage, selection},
		"unknown flag":              {[]string{"--rpc", "https://" + marker + "@invalid", "--heights", "10", "--" + marker}, exitUsage, "invalid state-witness capture arguments"},
		"credential in source":      {[]string{"--rpc", "http://" + marker + "@127.0.0.1:1", "--rate", "5", "--heights", "10"}, exitUnavailable, "height 10: the block is unavailable"},
		"other node":                {[]string{"--rpc", server.URL, "--rate", "5", "--heights", "10", "--node", "0x00000000000000000000000000000000000000bb"}, exitDataErr, "not the declared --node"},
		"unknown height":            {[]string{"--rpc", server.URL, "--rate", "5", "--heights", "11"}, exitDataErr, "height 11: the node has no block"},
		"unconfigured contract":     {[]string{"--rpc", server.URL, "--heights", "10", "--contract", "0x0000000000000000000000000000000000001004"}, exitDataErr, "height 10: the contract is not the configured"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runCaptureArgs(append(slices.Clone(base), c.args...)...)
			if code != c.code || stdout != "" || !strings.Contains(stderr, c.msg) || strings.Contains(stderr, marker) {
				t.Fatal(code, stdout, stderr)
			}
			if entries, _ := os.ReadDir(filepath.Join(root, "proofs")); len(entries) != 0 {
				t.Fatal("a refused capture wrote proofs")
			}
		})
	}
	// A second implementation with a different state is a mismatch.
	changed := &witnessNode{t: t, states: map[uint64]*witnessState{10: newWitnessState(t, 10, []witnessCandidate{{common.HexToAddress("0xa1"), nil}}, false)}}
	compare := httptest.NewServer(changed)
	defer compare.Close()
	if code, _, stderr := runCaptureArgs("--rpc", server.URL, "--compare-rpc", compare.URL, "--rate", "5", "--contract", witnessContract.Hex(),
		"--heights", "10", "--root", root, "--config", "genesis.json", "--out", "proofs"); code != exitDataErr || !strings.Contains(stderr, "height 10: the second implementation returned a different proof") {
		t.Fatal(code, stderr)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "proofs")); len(entries) != 0 {
		t.Fatal("a refused comparison wrote proofs")
	}
}
