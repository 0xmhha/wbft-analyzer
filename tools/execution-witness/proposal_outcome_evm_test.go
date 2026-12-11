package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/systemcontracts"
	"github.com/holiman/uint256"
)

// councilChain runs real transactions against the reviewed council runtime
// through the same replay path as the transitions mode.
type councilChain struct {
	t         *testing.T
	st        *state.StateDB
	chain     *chainContext
	contracts params.SystemContracts
	council   common.Address
	nonces    map[common.Address]uint64
	number    int64
}

const councilExpiry = 100

func newCouncilChain(t *testing.T, members ...*ecdsa.PrivateKey) *councilChain {
	t.Helper()
	db := rawdb.NewMemoryDatabase()
	t.Cleanup(func() { _ = db.Close() })
	backend := state.NewDatabase(db)
	t.Cleanup(func() { _ = backend.TrieDB().Close() })
	st, err := state.New(types.EmptyRootHash, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	council := common.HexToAddress("0x0000000000000000000000000000000000c0c111")
	addresses := []string{}
	for _, key := range members {
		member := crypto.PubkeyToAddress(key.PublicKey)
		addresses = append(addresses, member.Hex())
		st.AddBalance(member, uint256.NewInt(1e18))
	}
	contracts := params.SystemContracts{GovCouncil: &params.SystemContract{Address: council, Version: "v1", Params: map[string]string{"members": strings.Join(addresses, ","), "quorum": "2", "expiry": "100", "memberVersion": "1"}}}
	transition, err := systemcontracts.GetSystemContractsTransition(&contracts, &types.GenesisAlloc{})
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range transition.Codes {
		st.SetCode(code.Address, common.FromHex(code.Code))
	}
	for _, slot := range transition.States {
		st.SetState(slot.Address, slot.Key, slot.Value)
	}
	st.Finalise(true)
	config := *params.AllEthashProtocolChanges
	config.ChainID = big.NewInt(12345)
	chain := &chainContext{config: &config, states: backend, headers: map[uint64]*types.Header{}, byHash: map[common.Hash]uint64{}, td: map[uint64]*big.Int{}}
	contracts.GovCouncil.Params = nil
	return &councilChain{t: t, st: st, chain: chain, contracts: contracts, council: council, nonces: map[common.Address]uint64{}, number: 1}
}

// call executes one council call in its own block at the given header time and
// returns the recorded transition point as the report encodes it.
func (c *councilChain) call(key *ecdsa.PrivateKey, time uint64, method string, args ...any) map[string]json.RawMessage {
	c.t.Helper()
	data, err := transitionABI.Pack(method, args...)
	if err != nil {
		c.t.Fatal(err)
	}
	header := &types.Header{Number: big.NewInt(c.number), Difficulty: big.NewInt(1), GasLimit: 10000000, BaseFee: big.NewInt(0), Time: time}
	c.number++
	from := crypto.PubkeyToAddress(key.PublicKey)
	tx, err := types.SignTx(types.NewTx(&types.LegacyTx{Nonce: c.nonces[from], To: &c.council, Gas: 5000000, GasPrice: big.NewInt(1), Value: big.NewInt(0), Data: data}), types.MakeSigner(c.chain.config, header.Number, header.Time), key)
	if err != nil {
		c.t.Fatal(err)
	}
	c.nonces[from]++
	capture := &transitionCapture{ctx: context.Background(), blocks: []BlockTransition{}, transactions: []TransactionTransition{}}
	used := uint64(0)
	if _, _, err = applyWithTransitions(context.Background(), c.chain, header, c.st, tx, 0, new(core.GasPool).AddGas(header.GasLimit), &used, c.contracts, "0", capture); err != nil || len(capture.transactions) != 1 {
		c.t.Fatal(method, err)
	}
	raw, err := json.Marshal(capture.transactions[0])
	if err != nil {
		c.t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		c.t.Fatal(err)
	}
	return fields
}

func field(fields map[string]json.RawMessage, path ...string) string {
	raw := fields[path[0]]
	for _, name := range path[1:] {
		var next map[string]json.RawMessage
		if json.Unmarshal(raw, &next) != nil {
			return ""
		}
		raw = next[name]
	}
	var out string
	if json.Unmarshal(raw, &out) != nil {
		return ""
	}
	return out
}

func councilKey(t *testing.T, n byte) *ecdsa.PrivateKey {
	t.Helper()
	key, err := crypto.ToECDSA(common.LeftPadBytes([]byte{n}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Proposal outcomes recorded for real council executions follow the
// contract's own logs and statuses. A cancellation at exactly creation time
// plus expiry is not after expiry; one second later it is.
func TestProposalOutcomesOfCouncilExecutions(t *testing.T) {
	a, b := councilKey(t, 1), councilKey(t, 2)
	target, other := common.HexToAddress("0x00000000000000000000000000000000000b1ac1"), common.HexToAddress("0x00000000000000000000000000000000000b1ac2")
	expect := func(t *testing.T, fields map[string]json.RawMessage, outcome, status string) {
		t.Helper()
		if got := field(fields, "proposal_outcome"); got != outcome || field(fields, "proposal_after", "status") != status {
			t.Fatalf("outcome %q status %q, want %q %q", got, field(fields, "proposal_after", "status"), outcome, status)
		}
	}
	created := uint64(1000)
	for _, test := range []struct {
		name    string
		at      uint64
		outcome string
	}{{"at expiry", created + councilExpiry, "cancelled"}, {"after expiry", created + councilExpiry + 1, "cancelled_after_expiry"}} {
		t.Run("cancel "+test.name, func(t *testing.T) {
			c := newCouncilChain(t, a, b)
			expect(t, c.call(a, created, "proposeAddBlacklist", target), "voting", "1")
			cancelled := c.call(a, test.at, "cancelProposal", big.NewInt(1))
			expect(t, cancelled, test.outcome, "4")
			if field(cancelled, "proposal_before", "proposal_expiry") != "100" {
				t.Fatal("proposal expiry not read from storage")
			}
		})
	}
	t.Run("executions", func(t *testing.T) {
		c := newCouncilChain(t, a, b)
		c.call(a, created, "proposeAddBlacklist", target)
		c.call(a, created, "proposeAddBlacklist", target)
		expect(t, c.call(b, created+1, "cancelProposal", big.NewInt(1)), "reverted", "1")
		expect(t, c.call(b, created+1, "approveProposal", big.NewInt(1)), "executed", "3")
		// The second proposal names an address that is already blacklisted;
		// its execution fails without reverting.
		expect(t, c.call(b, created+2, "approveProposal", big.NewInt(2)), "execution_failed_retryable", "2")
		expect(t, c.call(a, created+3, "executeProposal", big.NewInt(2)), "execution_failed_retryable", "2")
		expect(t, c.call(a, created+4, "executeProposal", big.NewInt(2)), "execution_failed_retryable", "2")
		expect(t, c.call(a, created+5, "executeProposal", big.NewInt(2)), "failed_retry_limit", "6")
		c.call(a, created+6, "proposeAddBlacklist", other)
		expect(t, c.call(b, created+7, "disapproveProposal", big.NewInt(3)), "rejected", "7")
	})
	t.Run("terminal failure and expiry", func(t *testing.T) {
		c := newCouncilChain(t, a, b)
		c.call(a, created, "proposeAddBlacklist", target)
		c.call(a, created, "proposeAddBlacklist", target)
		c.call(a, created, "proposeAddBlacklist", other)
		c.call(b, created+1, "approveProposal", big.NewInt(1))
		c.call(b, created+2, "approveProposal", big.NewInt(2))
		expect(t, c.call(a, created+3, "executeWithFailure", big.NewInt(2)), "execution_failed_terminal", "6")
		expect(t, c.call(b, created+councilExpiry+1, "approveProposal", big.NewInt(3)), "expired", "5")
		expect(t, c.call(b, created+councilExpiry+2, "expireProposal", big.NewInt(3)), "unchanged", "5")
	})
}
