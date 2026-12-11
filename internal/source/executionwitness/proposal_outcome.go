package executionwitness

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

// Topics of the governance proposal events (keccak-256 of the signatures).
const (
	topicProposalExecuted  = "0x4fce71a6eb6a89b3e4c71722f870a263627cbfddc3a603c307803d89ad39e7cb" // ProposalExecuted(uint256,address,bool)
	topicProposalFailed    = "0x68d5d5ea31f430b04112f5edc367c01af04da56d10cd663fbfbc4fbe5f509c20" // ProposalFailed(uint256,address,bytes)
	topicProposalExpired   = "0xa07726147f0c03d4479e98c14466ffc4f275943ad74baa7e6bd84b99b02c80dc" // ProposalExpired(uint256,address)
	topicProposalCancelled = "0x74c34a008ce735d9fcf0bd03a9b238d212ad4c441c020661f4ffbb6442645b85" // ProposalCancelled(uint256,address)
	topicProposalRejected  = "0x6fa60fd92b2557298bb7b39e7b538b3f00ebf09b9f056bdeac7f0e5d57e8fcbb" // ProposalRejected(uint256,address,uint256,uint256)
)

func abiBool(v bool) Digest {
	word := make([]byte, 32)
	if v {
		word[31] = 1
	}
	sum := sha256.Sum256(word)
	return Digest{SHA256: hex.EncodeToString(sum[:]), Bytes: 32}
}

// proposalOutcome classifies a proposal transition from the receipt logs of
// the called contract. A cancellation is after expiry only when the block
// time is strictly greater than creation time plus the proposal expiry.
func proposalOutcome(method string, before, after *ProposalState, execution Transaction, blockTime string) string {
	if before == nil || after == nil {
		return ""
	}
	if execution.ReceiptStatus != "succeeded" || len(execution.Frames) == 0 || !execution.Frames[0].Effective {
		return "reverted"
	}
	id, ok := new(big.Int).SetString(after.ID, 10)
	if !ok || id.Sign() < 0 || id.BitLen() > 256 {
		return "unclassified"
	}
	idTopic := fmt.Sprintf("0x%064x", id)
	seen := map[string]int{}
	executed := map[bool]bool{}
	for _, log := range execution.Logs {
		if !strings.EqualFold(log.Address, execution.Frames[0].To) || len(log.Topics) < 2 || !strings.EqualFold(log.Topics[1], idTopic) {
			continue
		}
		topic := strings.ToLower(log.Topics[0])
		seen[topic]++
		if topic == topicProposalExecuted {
			switch log.Data {
			case abiBool(true):
				executed[true] = true
			case abiBool(false):
				executed[false] = true
			}
		}
	}
	switch {
	case method == "cancelProposal" && before.Status == "1" && after.Status == "4" && seen[topicProposalCancelled] > 0:
		created, c := new(big.Int).SetString(before.CreatedAt, 10)
		expiry, e := new(big.Int).SetString(before.ProposalExpiry, 10)
		now, n := new(big.Int).SetString(blockTime, 10)
		if !c || !e || !n {
			return "unclassified"
		}
		if now.Cmp(new(big.Int).Add(created, expiry)) > 0 {
			return "cancelled_after_expiry"
		}
		return "cancelled"
	case executed[false] && after.Status == "6":
		return "execution_failed_terminal"
	case executed[false] && after.Status == "2":
		return "execution_failed_retryable"
	case executed[true] && after.Status == "3":
		return "executed"
	case seen[topicProposalFailed] > 0 && after.Status == "6":
		return "failed_retry_limit"
	case seen[topicProposalExpired] > 0 && after.Status == "5":
		return "expired"
	case seen[topicProposalRejected] > 0 && after.Status == "7":
		return "rejected"
	case len(execution.Logs) == 0 && before.Status == after.Status:
		return "unchanged"
	case after.Status == "1":
		return "voting"
	case after.Status == "2":
		return "approved"
	}
	return "unclassified"
}
