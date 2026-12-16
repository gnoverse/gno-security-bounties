package security_bounties

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"errors"
	"strconv"
	"strings"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/nt/markdown/sanitize/v0"
	"gno.land/r/gov/dao"
)

func Payout(cur realm, records []bt.Record) {
	if err := payoutDispatch(0, cur, records); err != nil {
		panic(err.Error())
	}
}

func payoutDispatch(_ int, rlm realm, records []bt.Record) error {
	if upgraded != nil {
		return upgraded.Payout(0, rlm, records)
	}
	return payoutV1(0, rlm, records)
}

func payoutV1(_ int, rlm realm, records []bt.Record) error {
	if err := requireLive(0, rlm); err != nil {
		return err
	}
	return auth.DoByPrevious(0, rlm, "payout", func() error {
		return executePayout(0, rlm, records)
	})
}

// checkPayoutRecords validates a payout request against the current on-chain
// bounty records.  It performs no mutation.  It returns the matched bounty
// pointers, normalized request records, and per-denom totals.
func checkPayoutRecords(records []bt.Record) ([]*bountyRecord, []bt.Record, map[string]int64, error) {
	if len(records) == 0 {
		return nil, nil, nil, errors.New("payout request is empty")
	}
	seen := make(map[int64]bool, len(records))
	recs := make([]*bountyRecord, len(records))
	norm := make([]bt.Record, len(records))
	totals := make(map[string]int64)
	for i, r := range records {
		if r.ID <= 0 {
			return nil, nil, nil, errors.New("invalid bounty ID in payout request")
		}
		if seen[r.ID] {
			return nil, nil, nil, errors.New("duplicate bounty ID in payout request: " + strconv.FormatInt(r.ID, 10))
		}
		seen[r.ID] = true
		rec := getBountyRec(r.ID)
		if rec == nil {
			return nil, nil, nil, errors.New("bounty not found: " + strconv.FormatInt(r.ID, 10))
		}
		if rec.paid {
			return nil, nil, nil, errors.New("bounty is already paid: " + strconv.FormatInt(r.ID, 10))
		}
		if !rec.recipientAddr.IsValid() {
			return nil, nil, nil, errors.New("bounty has no valid payout address: " + strconv.FormatInt(r.ID, 10))
		}
		if r.Target != rec.recipientAddr {
			return nil, nil, nil, errors.New("recipient address mismatch for bounty: " + strconv.FormatInt(r.ID, 10))
		}
		reqAmount, err := copyValidatedCoins(r.Amount)
		if err != nil {
			return nil, nil, nil, errors.New("invalid payout amount for bounty " + strconv.FormatInt(r.ID, 10))
		}
		if !coinsEqual(reqAmount, rec.amount) {
			return nil, nil, nil, errors.New("amount mismatch for bounty: " + strconv.FormatInt(r.ID, 10))
		}
		for _, c := range rec.amount {
			if err := addToTotal(totals, c); err != nil {
				return nil, nil, nil, err
			}
		}
		recs[i] = rec
		norm[i] = bt.Record{ID: rec.id, Target: rec.recipientAddr, Amount: cloneCoins(rec.amount)}
	}
	return recs, norm, totals, nil
}

func executePayout(_ int, rlm realm, records []bt.Record) error {
	recs, norm, totals, err := checkPayoutRecords(records)
	if err != nil {
		return err
	}
	from := rlm.Address()
	sendBanker := banker.NewBanker(banker.BankerTypeRealmSend, rlm)
	for denom, total := range totals {
		bal := sendBanker.GetCoin(from, denom)
		if bal < total {
			return errors.New("insufficient realm balance for denom: " + denom)
		}
	}
	for i := range recs {
		sendBanker.SendCoins(from, recs[i].recipientAddr, norm[i].Amount)
	}
	payoutID := nextPayoutID
	nextPayoutID++
	height := runtime.ChainHeight()
	payoutRec := &payoutRecord{
		id:      payoutID,
		height:  height,
		records: cloneRecords(norm),
	}
	payouts.Set(idKey(payoutID), payoutRec)
	for i := range recs {
		rec := recs[i]
		rec.paid = true
		rec.paidAt = height
		rec.paidTo = rec.recipientAddr
		rec.payoutID = payoutID
		bounties.Set(idKey(rec.id), rec)
		chain.Emit("BountyPaid",
			"id", strconv.FormatInt(rec.id, 10),
			"payout", strconv.FormatInt(payoutID, 10),
			"target", rec.recipientAddr.String(),
			"amount", rec.amount.String(),
		)
	}
	chain.Emit("PayoutExecuted",
		"id", strconv.FormatInt(payoutID, 10),
		"height", strconv.FormatInt(height, 10),
		"count", strconv.Itoa(len(recs)),
	)
	return nil
}

// NewPayoutProposal builds a GovDAO proposal that, when executed, performs a
// payout only if the passed records still exactly match the moderator-written
// bounty records.  On any mismatch the executor returns an error and no state
// or coins move.
func NewPayoutProposal(cur realm, records []bt.Record) dao.ProposalRequest {
	if upgraded != nil {
		return toProposalRequest(upgraded.NewPayoutProposal(cross(cur), records))
	}
	// Validate now for early feedback and build an owned snapshot so the
	// proposal never aliases the caller's slice.
	recs, norm, _, err := checkPayoutRecords(records)
	if err != nil {
		panic(err.Error())
	}
	snapshot := cloneRecords(norm)
	var desc strings.Builder
	desc.WriteString("This proposal approves a security bounty payout that must exactly match the moderators' on-chain bounty records.\n\n")
	for i, r := range norm {
		rec := recs[i]
		desc.WriteString("- Bounty #")
		desc.WriteString(strconv.FormatInt(r.ID, 10))
		desc.WriteString(": ")
		desc.WriteString(sanitize.InlineCode(r.Amount.String()))
		desc.WriteString(" to ")
		desc.WriteString(sanitize.InlineCode(r.Target.String()))
		desc.WriteString(" (recipient: ")
		desc.WriteString(sanitize.InlineText(rec.recipientName))
		desc.WriteString(")\n")
	}
	desc.WriteString("\nIf the moderator changes, removes, or pays any listed bounty before execution, this proposal's payout aborts entirely.")

	cb := func(cur realm) error {
		return payoutDispatch(0, cur, snapshot)
	}
	e := dao.NewSimpleExecutor(0, cur, cb, "Security bounty payout")
	return dao.NewProposalRequest("Pay Security Bounties", desc.String(), e)
}
