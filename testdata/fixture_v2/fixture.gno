// Package security_bounties_fixture is a test-only realm used by the v1
// upgrade-routing tests. It implements the shared BountyProgram interface
// from a different realm so tests can verify token forwarding, owner auth,
// and proxy-bank capabilities across a real realm boundary.
package security_bounties_fixture

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"errors"
	"strconv"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/moul/authz/v0"
)

// Program is a minimal test-only implementation of bt.BountyProgram used to
// exercise upgrade routing, proxy-bank payouts, and rollback synchronization.
type Program struct {
	// Owner is the fixture's configured owner address and sole moderator.
	Owner address
	// Count is returned by BountyCount and incremented by AddBounty.
	Count int64
	// AddCalls counts successful AddBounty calls.
	AddCalls int
	// UpdateCalls counts successful UpdateBounty calls.
	UpdateCalls int
	// RemoveCalls counts successful RemoveBounty calls.
	RemoveCalls int
	// OutlineCalls counts successful SetOutline calls.
	OutlineCalls int
	// AddModCalls counts successful AddModerator calls.
	AddModCalls int
	// RemModCalls counts successful RemoveModerator calls.
	RemModCalls int
	// PayoutCalls counts successful Payout calls.
	PayoutCalls int
	// auth enforces owner authorization for fixture mutations.
	auth *authz.Authorizer
	// bounty is the fixture's single migrated bounty, if any.
	bounty bt.Bounty
	// payment is the fixture's single recorded payout, if any.
	payment bt.Payout
}

// New returns a fresh fixture Program owned by owner with a reported count of 5.
func New(owner address) *Program {
	return &Program{
		Owner: owner,
		Count: 5,
		auth:  authz.NewWithAuthority(authz.NewMemberAuthority(owner)),
	}
}

// NewWithBounty returns a fixture Program owned by owner with one migrated
// bounty in its single-bounty ledger.
func NewWithBounty(owner address, bounty bt.Bounty) *Program {
	p := New(owner)
	p.bounty = bounty
	p.Count = 1
	return p
}

// UpgradeInfo returns the fixture's identity and configuration snapshot for
// owner and migrated bounty ID validation.
func (p *Program) UpgradeInfo(cur realm) bt.UpgradeInfo {
	return bt.NewUpgradeInfo(0, cur, p, "v2", "owner="+p.Owner.String()+"; bounty="+strconv.FormatInt(p.bounty.ID, 10))
}

// Render returns a marker string identifying the fixture and requested path.
func (p *Program) Render(cur realm, path string) string {
	return "fixture-render:" + path
}

// BountyCount returns the fixture's configured bounty count.
func (p *Program) BountyCount() int64 { return p.Count }

// PayoutCount returns the ID of the fixture's single recorded payout.
func (p *Program) PayoutCount() int64 { return p.payment.ID }

// ModeratorCount returns the fixture's fixed reported moderator count.
func (p *Program) ModeratorCount() int64 { return 2 }

// Outline returns the fixture's fixed outline string.
func (p *Program) Outline() string { return "fixture-outline" }

// Authority returns the fixture's owner authority description.
func (p *Program) Authority() string { return "fixture-authority" }

// IsModerator reports whether addr equals the fixture owner.
func (p *Program) IsModerator(addr address) bool {
	return addr == p.Owner
}

// GetModerators returns the fixture owner as its only moderator.
func (p *Program) GetModerators() []address { return []address{p.Owner} }

// GetBounty returns the migrated bounty when its ID matches, otherwise a
// placeholder unpaid bounty for id.
func (p *Program) GetBounty(id int64) (bt.Bounty, bool) {
	if p.bounty.ID != 0 && p.bounty.ID == id {
		return p.bounty, true
	}
	return bt.Bounty{
		ID:            id,
		Ref:           "fixture-ref",
		RecipientName: "fixture-user",
		Amount:        chain.Coins{{Denom: "ugnot", Amount: 1}},
		Status:        bt.StatusUnpaid,
	}, true
}

// ListBounties returns one placeholder bounty record for listing tests.
func (p *Program) ListBounties(offset, count int) []bt.Bounty {
	return []bt.Bounty{{ID: 77, Ref: "fixture-list"}}
}

// GetPayout returns the fixture's recorded payout when its ID matches,
// otherwise a placeholder payout for id.
func (p *Program) GetPayout(id int64) (bt.Payout, bool) {
	if p.payment.ID != 0 && p.payment.ID == id {
		return p.payment, true
	}
	return bt.Payout{ID: id, Height: 88}, true
}

// ListPayouts returns one placeholder payout record for listing tests.
func (p *Program) ListPayouts(offset, count int) []bt.Payout {
	return []bt.Payout{{ID: 700}}
}

// AddBounty authorizes the moderator action, records one placeholder bounty
// with ID 600, and returns that ID.
func (p *Program) AddBounty(_ int, rlm realm, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) (int64, error) {
	err := p.auth.DoByPrevious(0, rlm, "add_bounty", func() error {
		p.AddCalls++
		p.Count++
		p.bounty = bt.Bounty{ID: 600, RecipientName: recipientName, RecipientAddr: recipientAddr, Amount: amount, Status: bt.StatusUnpaid}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return 600, nil
}

// UpdateBounty authorizes the moderator action and increments UpdateCalls.
func (p *Program) UpdateBounty(_ int, rlm realm, id int64, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) error {
	return p.auth.DoByPrevious(0, rlm, "update_bounty", func() error {
		p.UpdateCalls++
		return nil
	})
}

// RemoveBounty authorizes the moderator action and increments RemoveCalls.
func (p *Program) RemoveBounty(_ int, rlm realm, id int64) error {
	return p.auth.DoByPrevious(0, rlm, "remove_bounty", func() error {
		p.RemoveCalls++
		return nil
	})
}

// SetOutline authorizes the moderator action and increments OutlineCalls.
func (p *Program) SetOutline(_ int, rlm realm, outline string) error {
	return p.auth.DoByPrevious(0, rlm, "set_outline", func() error {
		p.OutlineCalls++
		return nil
	})
}

// AddModerator authorizes the owner action and increments AddModCalls.
func (p *Program) AddModerator(_ int, rlm realm, addr address) error {
	return p.auth.DoByPrevious(0, rlm, "add_moderator", func() error {
		p.AddModCalls++
		return nil
	})
}

// RemoveModerator authorizes the owner action and increments RemModCalls.
func (p *Program) RemoveModerator(_ int, rlm realm, addr address) error {
	return p.auth.DoByPrevious(0, rlm, "remove_moderator", func() error {
		p.RemModCalls++
		return nil
	})
}

// TransferOwnership transfers the fixture's own authorization to newAuthority
// and updates Owner to the previous caller address.
func (p *Program) TransferOwnership(_ int, rlm realm, newAuthority authz.Authority) error {
	if err := p.auth.Transfer(0, rlm, newAuthority); err != nil {
		return err
	}
	p.Owner = rlm.Previous().Address()
	return nil
}

// Payout authorizes the owner action, verifies the single migrated bounty
// matches records[0], sends coins from the proxy bank via rlm, and records the
// paid status and payout batch.
func (p *Program) Payout(_ int, rlm realm, records []bt.Record) error {
	return p.auth.DoByPrevious(0, rlm, "payout", func() error {
		if len(records) != 1 || records[0].ID != p.bounty.ID || p.bounty.Status != bt.StatusUnpaid || records[0].Target != p.bounty.RecipientAddr || records[0].Amount.String() != p.bounty.Amount.String() {
			return errors.New("fixture: payout mismatch")
		}
		b := banker.NewBanker(banker.BankerTypeRealmSend, rlm)
		b.SendCoins(rlm.Address(), records[0].Target, records[0].Amount)
		p.PayoutCalls++
		p.bounty.Status = bt.StatusPaid
		p.bounty.PaidTo = records[0].Target
		p.bounty.PaidAt = runtime.ChainHeight()
		p.bounty.PayoutID = 1
		p.payment = bt.Payout{ID: 1, Height: p.bounty.PaidAt, Records: records}
		return nil
	})
}
