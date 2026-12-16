package security_bounties

import (
	"chain"
	"errors"
	"strconv"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/moul/addrset/v0"
	"gno.land/p/moul/authz/v0"
	"gno.land/p/nt/bptree/v0"
)

const (
	realmPkgPath    = "gno.land/r/gnoland/security_bounties/v1"
	realmURLPath    = "/r/gnoland/security_bounties/v1"
	govDAORealmPath = "gno.land/r/gov/dao"

	maxRefLen                 = 128
	maxTitleLen               = 200
	maxLinkLen                = 512
	maxNotesLen               = 4096
	maxOutlineLen             = 16384
	maxRecipientNameLen       = 128
	maxDenomLen               = 274
	maxCoinsPerAmount         = 16
	maxListLimit              = 100
	defaultPageSize           = 10
	maxInt64            int64 = 9223372036854775807
)

const defaultOutline = `## About the program

This realm tracks security advisories reported by outside researchers and the bounty set for each one.

- **Moderators** add, update, and remove unpaid bounty records, associate a recipient username and optional payout address, and edit this outline.
- **The owner** (currently GovDAO) appoints moderators and approves payouts. A payout is one atomic batch. Each entry in the payout request must match the moderator-written bounty record exactly: same bounty ID, recipient address, and full amount. If any entry does not match, the entire payout aborts.
- Once a bounty is paid, its record and recipient address are locked.
- The owner can set a replacement implementation matching the shared BountyProgram interface; once set, all normal realm requests are routed to it.

To report a vulnerability, follow the Gno security policy and contact the security team through its official channels.`

var (
	auth       *authz.Authorizer
	moderators addrset.Set

	bounties = bptree.NewBPTree32()
	payouts  = bptree.NewBPTree32()

	nextBountyID int64 = 1
	nextPayoutID int64 = 1

	outline = defaultOutline

	// upgraded, when non-nil, is the replacement implementation to which all
	// normal realm requests are routed.  It is set and cleared only through
	// the owner-gated SetUpgrade entrypoint.
	upgraded bt.BountyProgram
)

func init() {
	auth = authz.NewWithAuthority(
		authz.NewContractAuthority(govDAORealmPath, authPassThrough),
	)
}

func authPassThrough(_ string, action authz.PrivilegedAction) error {
	return action()
}

// bountyRecord is the realm's live internal bounty state.
type bountyRecord struct {
	id            int64
	ref           string
	title         string
	link          string
	notes         string
	recipientName string
	recipientAddr address
	amount        chain.Coins
	paid          bool
	paidAt        int64
	paidTo        address
	payoutID      int64
}

// payoutRecord is the realm's live internal payout-batch state.
type payoutRecord struct {
	id      int64
	height  int64
	records []bt.Record
}

func idKey(id int64) string {
	s := strconv.FormatInt(id, 10)
	for len(s) < 20 {
		s = "0" + s
	}
	return s
}

func getBountyRec(id int64) *bountyRecord {
	if id <= 0 {
		return nil
	}
	raw := bounties.Get(idKey(id))
	if raw == nil {
		return nil
	}
	rec, _ := raw.(*bountyRecord)
	return rec
}

func getPayoutRec(id int64) *payoutRecord {
	if id <= 0 {
		return nil
	}
	raw := payouts.Get(idKey(id))
	if raw == nil {
		return nil
	}
	rec, _ := raw.(*payoutRecord)
	return rec
}

func toBounty(rec *bountyRecord) bt.Bounty {
	status := bt.StatusUnpaid
	if rec.paid {
		status = bt.StatusPaid
	}
	return bt.Bounty{
		ID:            rec.id,
		Ref:           rec.ref,
		Title:         rec.title,
		Link:          rec.link,
		Notes:         rec.notes,
		RecipientName: rec.recipientName,
		RecipientAddr: rec.recipientAddr,
		Amount:        cloneCoins(rec.amount),
		Status:        status,
		PaidAt:        rec.paidAt,
		PaidTo:        rec.paidTo,
		PayoutID:      rec.payoutID,
	}
}

func toPayout(rec *payoutRecord) bt.Payout {
	return bt.Payout{
		ID:      rec.id,
		Height:  rec.height,
		Records: cloneRecords(rec.records),
	}
}

func cloneCoins(coins chain.Coins) chain.Coins {
	out := make(chain.Coins, len(coins))
	copy(out, coins)
	return out
}

func cloneRecord(r bt.Record) bt.Record {
	return bt.Record{
		ID:     r.ID,
		Target: r.Target,
		Amount: cloneCoins(r.Amount),
	}
}

func cloneRecords(records []bt.Record) []bt.Record {
	out := make([]bt.Record, len(records))
	for i := range records {
		out[i] = cloneRecord(records[i])
	}
	return out
}

var errNotLive = errors.New("unauthorized: realm value is not current")
