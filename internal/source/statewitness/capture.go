package statewitness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// MaxProofRounds bounds the requests for one height. The reviewed layout needs
// at most four: the length, the entries, the positions and key heads, and the
// key words.
const MaxProofRounds = 8

var (
	ErrUnstable  = errors.New("validator-state key set did not become exact")
	ErrNodeError = errors.New("node returned a JSON-RPC error")
)

// Poster sends one JSON-RPC request body and returns the response body.
type Poster interface {
	Post(ctx context.Context, body []byte) ([]byte, error)
}

// ProofCapture is a fixed-height eth_getProof request whose keys are the exact
// read set of the reviewed validator layout, and the node's response bytes.
type ProofCapture struct {
	Request  []byte
	Response []byte
	State    ValidatorState
	Rounds   int
}

// ProofRequest is the request that VerifyRPC accepts for these keys: ID 1,
// 32-byte keys in reading order and the minimal hex block tag.
func ProofRequest(contract common.Address, keys []common.Hash, number uint64) []byte {
	slots := make([]string, len(keys))
	for i, key := range keys {
		slots[i] = key.Hex()
	}
	raw, _ := json.Marshal(struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  []any  `json:"params"`
	}{"2.0", 1, "eth_getProof", []any{strings.ToLower(contract.Hex()), slots, "0x" + strconv.FormatUint(number, 16)}})
	return raw
}

// CaptureProof requests the proof of contract at number, first for the layout
// length and then for the keys that each response reveals, until a response
// proves exactly the requested keys and they are the complete read set. Every
// response is authenticated under root, so VerifyRPC and DecodeValidatorState
// accept the returned pair with that root. Transport errors of c are returned
// unchanged; the other errors are this package's.
func CaptureProof(ctx context.Context, c Poster, contract common.Address, number uint64, root common.Hash) (ProofCapture, error) {
	keys, _, _ := ProofKeys(VerifiedAccount{})
	height := new(big.Int).SetUint64(number)
	for round := 1; round <= MaxProofRounds; round++ {
		request := ProofRequest(contract, keys, number)
		response, err := c.Post(ctx, request)
		if err != nil {
			return ProofCapture{}, err
		}
		if code, failed := rpcError(response); failed {
			return ProofCapture{}, fmt.Errorf("%w %d", ErrNodeError, code)
		}
		account, err := VerifyRPC(request, response, height, contract, root)
		if err != nil {
			return ProofCapture{}, err
		}
		// The runtime is checked before the layout is followed further.
		state, decodeErr := DecodeValidatorState(account)
		if errors.Is(decodeErr, ErrLayout) {
			return ProofCapture{}, decodeErr
		}
		next, complete, err := ProofKeys(account)
		if err != nil {
			return ProofCapture{}, err
		}
		if complete && slices.Equal(next, keys) {
			if decodeErr != nil {
				return ProofCapture{}, decodeErr
			}
			return ProofCapture{Request: request, Response: response, State: state, Rounds: round}, nil
		}
		keys = next
	}
	return ProofCapture{}, ErrUnstable
}

func rpcError(response []byte) (int, bool) {
	var envelope struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(response, &envelope) != nil || envelope.Error == nil {
		return 0, false
	}
	return envelope.Error.Code, true
}

// SameProof reports whether two eth_getProof responses carry the same result
// after hex normalization: lowercase digits, minimal quantities and 32-byte
// storage keys. Envelope IDs and member order do not matter.
func SameProof(a, b []byte) bool {
	x, okA := normalizedProof(a)
	y, okB := normalizedProof(b)
	return okA && okB && reflect.DeepEqual(x, y)
}

func normalizedProof(raw []byte) (AccountProof, bool) {
	var res proofResponse
	if exactJSON(raw, MaxAccountBytes, &res) != nil {
		return AccountProof{}, false
	}
	p := res.Result
	balance, e1 := quantity(p.Balance, 256)
	nonce, e2 := quantity(p.Nonce, 64)
	if e1 != nil || e2 != nil {
		return AccountProof{}, false
	}
	lower := func(list []string) []string {
		out := make([]string, len(list))
		for i, s := range list {
			out[i] = strings.ToLower(s)
		}
		return out
	}
	out := AccountProof{Address: strings.ToLower(p.Address), AccountProof: lower(p.AccountProof), Balance: hexutil.EncodeBig(balance),
		CodeHash: strings.ToLower(p.CodeHash), Nonce: hexutil.EncodeBig(nonce), StorageHash: strings.ToLower(p.StorageHash), StorageProof: []StorageProof{}}
	for _, slot := range p.StorageProof {
		key, e1 := storageKey(slot.Key)
		value, e2 := quantity(slot.Value, 256)
		if e1 != nil || e2 != nil {
			return AccountProof{}, false
		}
		out.StorageProof = append(out.StorageProof, StorageProof{Key: key.Hex(), Value: hexutil.EncodeBig(value), Proof: lower(slot.Proof)})
	}
	return out, true
}
