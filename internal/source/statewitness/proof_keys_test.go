package statewitness

import (
	"math/big"
	"slices"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// partial keeps only the proven values of the given slots.
func partial(a VerifiedAccount, slots []common.Hash) VerifiedAccount {
	out := a
	out.values = map[common.Hash]common.Hash{}
	for _, slot := range slots {
		if v, ok := a.values[slot]; ok {
			out.values[slot] = v
		}
	}
	return out
}

// ProofKeys discovers the exact read set of DecodeValidatorState one layout
// level at a time: length, array entries, positions and key heads, then the
// two words of each long key.
func TestProofKeysDiscoverTheExactReadSet(t *testing.T) {
	full := validatorExample(t)
	array, positions, keys := common.HexToHash("0x33"), common.HexToHash("0x34"), common.HexToHash("0x37")
	data := crypto.Keccak256Hash(array[:])
	one, two := common.HexToAddress("0x01"), common.HexToAddress("0x02")
	head := mappingSlot(keys, one)
	start := crypto.Keccak256Hash(head[:])
	levels := [][]common.Hash{
		{array},
		{array, addSlot(data, 0), addSlot(data, 1)},
		{array, addSlot(data, 0), mappingSlot(positions, one), head, addSlot(data, 1), mappingSlot(positions, two), mappingSlot(keys, two)},
		{array, addSlot(data, 0), mappingSlot(positions, one), head, start, addSlot(start, 1), addSlot(data, 1), mappingSlot(positions, two), mappingSlot(keys, two)},
	}
	// Each round proves the keys of the round before; a round whose keys
	// are all proven and equal to the request is stable.
	requested := []common.Hash{}
	for round, want := range append(levels, levels[len(levels)-1]) {
		got, complete, err := ProofKeys(partial(full, requested))
		if err != nil || !slices.Equal(got, want) || complete != (round == len(levels)) {
			t.Fatalf("round %d: keys %v complete %v err %v; want %v", round, got, complete, err, want)
		}
		requested = got
	}
	// The final read set is exactly the set DecodeValidatorState accepts.
	state, err := DecodeValidatorState(partial(full, requested))
	if err != nil || state.Slots != len(requested) || len(state.Candidates) != 2 {
		t.Fatal("discovered read set refused", state, err)
	}
	// A proven extra slot is not part of the read set; a request with it is
	// refused, a request without it is accepted.
	extra := partial(full, requested)
	extra.values[common.HexToHash("0xff")] = common.Hash{}
	got, complete, err := ProofKeys(extra)
	if err != nil || !complete || !slices.Equal(got, requested) {
		t.Fatal("extra slot changed the read set", got, complete, err)
	}
	if _, err := DecodeValidatorState(extra); err == nil {
		t.Fatal("extra slot accepted")
	}
	// One missing slot makes the set incomplete but keeps it in the read set.
	missing := partial(full, requested[:len(requested)-1])
	got, complete, err = ProofKeys(missing)
	if err != nil || complete || !slices.Equal(got, requested) {
		t.Fatal("missing slot not reported", got, complete, err)
	}
	if _, err := DecodeValidatorState(missing); err == nil {
		t.Fatal("missing slot accepted")
	}
}

// An empty proven set needs only the length; values that the decoder refuses
// are refused while discovering keys as well.
func TestProofKeysEmptySetAndInvalidValues(t *testing.T) {
	empty := VerifiedAccount{codeHash: validatorRuntime, values: map[common.Hash]common.Hash{common.HexToHash("0x33"): {}}}
	got, complete, err := ProofKeys(empty)
	if err != nil || !complete || !slices.Equal(got, []common.Hash{common.HexToHash("0x33")}) {
		t.Fatal("empty set read set differs", got, complete, err)
	}
	for name, mutate := range map[string]func(*VerifiedAccount){
		"oversized set": func(a *VerifiedAccount) {
			a.values[common.HexToHash("0x33")] = common.BigToHash(big.NewInt(MaxCandidates + 1))
		},
		"unsupported key length": func(a *VerifiedAccount) {
			a.values[mappingSlot(common.HexToHash("0x37"), common.HexToAddress("0x01"))] = common.HexToHash("0x63")
		},
		"incorrect position": func(a *VerifiedAccount) {
			a.values[mappingSlot(common.HexToHash("0x34"), common.HexToAddress("0x02"))] = common.HexToHash("0x01")
		},
		"duplicate candidate": func(a *VerifiedAccount) {
			start := crypto.Keccak256Hash(common.HexToHash("0x33").Bytes())
			a.values[addSlot(start, 1)] = common.HexToHash("0x01")
		},
	} {
		t.Run(name, func(t *testing.T) {
			account := validatorExample(t)
			mutate(&account)
			if _, _, err := ProofKeys(account); err == nil {
				t.Fatal("invalid layout value accepted")
			}
		})
	}
}
