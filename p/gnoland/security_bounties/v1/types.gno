// Package security_bounties defines the shared data types and upgrade
// interface for the Gno security bounty program.
//
// The types here are intentionally pure: they are used by the v1 realm and
// by future versioned implementations that the realm can route through its
// upgrade hook.  Payout request records are the exact structure GovDAO (or
// any future owner) must pass when approving a payout; the realm checks each
// record against the moderator-written bounty record before moving any coins.
package security_bounties

import (
	"chain"

	"gno.land/p/moul/authz/v0"
)

// Status is the payment status of a bounty.
type Status string

const (
	// StatusUnpaid means the bounty has not been paid out yet and its fields
	// may still be edited or removed by a moderator.
	StatusUnpaid Status = "unpaid"
	// StatusPaid means the bounty has been paid out and is immutable.
	StatusPaid Status = "paid"
)

// Bounty is a snapshot of a bounty record.  Values are returned by copy; the
// realm never exposes a pointer to its live internal state.
type Bounty struct {
	// ID is the unique, monotonic bounty identifier assigned by the realm.
	ID int64

	// Ref is an optional advisory reference such as a GHSA ID or an internal
	// tracking reference.  Several bounties may cite the same Ref.
	Ref string

	// Title, Link and Notes are optional descriptive fields maintained by
	// moderators.
	Title string
	Link  string
	Notes string

	// RecipientName is the display username of the bounty recipient.
	RecipientName string
	// RecipientAddr is the optional payout address.  It may be set later by
	// a moderator, but must be a valid address before a payout can succeed.
	// Once the bounty is paid, the recipient fields are locked.
	RecipientAddr address

	// Amount is the full bounty amount in native coins.
	Amount chain.Coins

	// Status is StatusUnpaid or StatusPaid.
	Status Status

	// PaidAt is the block height at which the bounty was paid (0 if unpaid).
	PaidAt int64
	// PaidTo is the address that received the payout (zero if unpaid).
	PaidTo address
	// PayoutID is the ID of the payout batch that paid this bounty (0 if unpaid).
	PayoutID int64
}

// Record is one entry in a payout request.
//
// ID must identify an existing unpaid bounty.  Target must equal the stored
// bounty's recipient address, and Amount must equal the stored bounty's full
// amount.  The realm compares all three fields and aborts the whole payout on
// any mismatch.  A request may pay any subset of unpaid bounties, but each
// bounty may appear at most once.
type Record struct {
	ID     int64
	Target address
	Amount chain.Coins
}

// Payout is a completed, immutable payout batch.
type Payout struct {
	ID      int64
	Height  int64
	Records []Record
}

// BountyProgram is the shared interface for the bounty realm and any newer
// implementation that the owner routes it through.
//
// Methods other than Render take the caller's live cur realm token as a
// data argument: (`_ int, rlm realm, ...`).  The proxy forwards its current
// crossing frame token so the implementation can authorize against
// rlm.IsCurrent() and rlm.Previous().Address(), and can construct a
// RealmSend banker for the proxy realm's bank from rlm.  Implementations must
// not store rlm.
type BountyProgram interface {
	// Render renders the browsable markdown interface for the given path.
	Render(cur realm, path string) string

	// Read-only views.
	BountyCount() int64
	GetBounty(id int64) (Bounty, bool)
	ListBounties(offset, count int) []Bounty
	PayoutCount() int64
	GetPayout(id int64) (Payout, bool)
	ListPayouts(offset, count int) []Payout
	ModeratorCount() int64
	GetModerators() []address
	IsModerator(addr address) bool
	Outline() string
	Authority() string

	// Moderator actions.
	AddBounty(_ int, rlm realm, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) (int64, error)
	UpdateBounty(_ int, rlm realm, id int64, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) error
	RemoveBounty(_ int, rlm realm, id int64) error
	SetOutline(_ int, rlm realm, outline string) error

	// Owner actions.
	AddModerator(_ int, rlm realm, addr address) error
	RemoveModerator(_ int, rlm realm, addr address) error
	TransferOwnership(_ int, rlm realm, newAuthority authz.Authority) error
	Payout(_ int, rlm realm, records []Record) error

	// Governance proposal builders.  They return a dao.ProposalRequest value
	// boxed in any because /p/ packages cannot import /r/gov/dao.
	NewAddModeratorProposal(cur realm, addr address) any
	NewRemoveModeratorProposal(cur realm, addr address) any
	NewPayoutProposal(cur realm, records []Record) any
}
