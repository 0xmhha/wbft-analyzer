package statewitness

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"

	"github.com/0xmhha/wbft/crypto/bls"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const ValidatorLayout = "wbft-validator-keys/1"
const MaxCandidates = 4096

var (
	ErrLayout         = errors.New("unsupported validator-state layout")
	ErrValidatorState = errors.New("incomplete or inconsistent validator-state evidence")
	// Interpretation is restricted to this reviewed runtime, not merely to a
	// caller's layout label or the presence of similarly named storage slots.
	validatorRuntime = common.HexToHash("0xb5ce66a9f8c1a08247521c60191f8b11e31e472d8dc26ea163e66de307303dac")
)

type CandidateKey struct {
	Address   string `json:"address"`
	KeyBytes  int    `json:"key_bytes"`
	KeySHA256 string `json:"key_sha256"`
}

// ValidatorState authenticates a complete candidate/key read set at one
// contract. It does not establish the configured authority, an epoch's full
// consensus validity, or which transaction caused a change.
type ValidatorState struct {
	Layout      string         `json:"layout"`
	Contract    string         `json:"contract"`
	CodeHash    string         `json:"code_hash"`
	StateRoot   string         `json:"state_root"`
	StorageRoot string         `json:"storage_root"`
	Slots       int            `json:"slots"`
	Candidates  []CandidateKey `json:"candidates"`
	WithoutKeys []string       `json:"without_keys"`
}

// The reviewed layout uses an enumerable address set at slot 0x33 (array and
// one-based positions at 0x34) and a bytes mapping at slot 0x37.
var (
	validatorArray     = common.HexToHash("0x33")
	validatorPositions = common.HexToHash("0x34")
	validatorKeys      = common.HexToHash("0x37")
	// Solidity long bytes encode length*2+1 in the head. The supported
	// contract admits exactly 48-byte public keys.
	validatorLongKey = common.HexToHash("0x61")
)

func DecodeValidatorState(account VerifiedAccount) (ValidatorState, error) {
	if account.codeHash != validatorRuntime {
		return ValidatorState{}, ErrLayout
	}
	w := layoutWalk{account: account, strict: true, read: map[common.Hash]bool{}}
	candidates, withoutKeys, err := w.walk()
	if err != nil {
		return ValidatorState{}, err
	}
	// Every proven slot must be one that the layout reads.
	if len(w.read) != account.Slots() {
		return ValidatorState{}, ErrValidatorState
	}
	return ValidatorState{Layout: ValidatorLayout, Contract: strings.ToLower(account.address.Hex()), CodeHash: account.codeHash.Hex(), StateRoot: account.stateRoot.Hex(), StorageRoot: account.storageRoot.Hex(), Slots: account.Slots(), Candidates: candidates, WithoutKeys: withoutKeys}, nil
}

// ProofKeys returns the storage keys that DecodeValidatorState reads from the
// proven values of account, in reading order. complete reports that every one
// of them is proven. Otherwise the keys below an unproven value are not known
// yet; a request for the returned keys proves at least one more level, so the
// exact key set follows from repeated requests. A proven slot outside the
// returned keys is not part of the read set, and DecodeValidatorState refuses
// it. ProofKeys does not check the contract runtime; DecodeValidatorState
// does. Values that DecodeValidatorState refuses return its error.
func ProofKeys(account VerifiedAccount) (keys []common.Hash, complete bool, err error) {
	w := layoutWalk{account: account, read: map[common.Hash]bool{}}
	if _, _, err = w.walk(); err != nil {
		return nil, false, err
	}
	return w.keys, !w.missing, nil
}

// layoutWalk reads the reviewed layout from proven values. A strict walk
// refuses an unproven slot. Otherwise it records the slot as read, skips the
// values that depend on it and continues with the others.
type layoutWalk struct {
	account VerifiedAccount
	strict  bool
	keys    []common.Hash
	read    map[common.Hash]bool
	missing bool
}

func (w *layoutWalk) word(slot common.Hash) (common.Hash, bool, error) {
	if !w.read[slot] {
		w.read[slot] = true
		w.keys = append(w.keys, slot)
	}
	value, ok := w.account.Value(slot)
	if !ok {
		if w.strict {
			return common.Hash{}, false, ErrValidatorState
		}
		w.missing = true
	}
	return value, ok, nil
}

func (w *layoutWalk) walk() ([]CandidateKey, []string, error) {
	candidates, withoutKeys := []CandidateKey{}, []string{}
	length, ok, err := w.word(validatorArray)
	if err != nil || !ok {
		return candidates, withoutKeys, err
	}
	if !length.Big().IsUint64() || length.Big().Uint64() > MaxCandidates {
		return nil, nil, ErrValidatorState
	}
	count := length.Big().Uint64()
	seen := map[common.Address]bool{}
	data := crypto.Keccak256Hash(validatorArray[:])
	for i := uint64(0); i < count; i++ {
		entry, ok, err := w.word(addSlot(data, i))
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		if entry.Big().BitLen() > 160 {
			return nil, nil, ErrValidatorState
		}
		address := common.BytesToAddress(entry[12:])
		if address == (common.Address{}) || seen[address] {
			return nil, nil, ErrValidatorState
		}
		seen[address] = true
		position, ok, err := w.word(mappingSlot(validatorPositions, address))
		if err != nil {
			return nil, nil, err
		}
		if ok && position != common.BigToHash(new(big.Int).SetUint64(i+1)) {
			return nil, nil, ErrValidatorState
		}
		head := mappingSlot(validatorKeys, address)
		encoded, ok, err := w.word(head)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		key := []byte{}
		if encoded != (common.Hash{}) {
			if encoded != validatorLongKey {
				return nil, nil, ErrValidatorState
			}
			start := crypto.Keccak256Hash(head[:])
			first, ok1, err := w.word(start)
			if err != nil {
				return nil, nil, err
			}
			second, ok2, err := w.word(addSlot(start, 1))
			if err != nil {
				return nil, nil, err
			}
			if !ok1 || !ok2 {
				continue
			}
			key = append(key, first[:]...)
			key = append(key, second[:16]...)
			if _, err := bls.DecodePublicKey(key); err != nil {
				return nil, nil, ErrValidatorState
			}
		}
		label := strings.ToLower(address.Hex())
		sum := sha256.Sum256(key)
		candidates = append(candidates, CandidateKey{Address: label, KeyBytes: len(key), KeySHA256: hex.EncodeToString(sum[:])})
		if len(key) == 0 {
			withoutKeys = append(withoutKeys, label)
		}
	}
	return candidates, withoutKeys, nil
}

func mappingSlot(base common.Hash, address common.Address) common.Hash {
	return crypto.Keccak256Hash(common.LeftPadBytes(address[:], 32), base[:])
}

func addSlot(base common.Hash, offset uint64) common.Hash {
	// BytesToHash retains the low 256 bits, as Solidity slot arithmetic does.
	return common.BigToHash(new(big.Int).Add(base.Big(), new(big.Int).SetUint64(offset)))
}
