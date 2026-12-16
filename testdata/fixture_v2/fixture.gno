// Package security_bounties_fixture is a test-only realm used by the v1
// upgrade-routing tests. It implements the shared BountyProgram interface
// from a different realm so tests can verify token forwarding, owner auth,
// and proxy-bank capabilities across a real realm boundary.
package security_bounties_fixture

import (
	"chain"
	"chain/banker"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/moul/authz/v0"
	"gno.land/r/gov/dao"
)

type Program struct {
	Owner        address
	Count        int64
	AddCalls     int
	UpdateCalls  int
	RemoveCalls  int
	OutlineCalls int
	AddModCalls  int
	RemModCalls  int
	PayoutCalls  int
	auth         *authz.Authorizer
}

func New(owner address) *Program {
	return &Program{
		Owner: owner,
		Count: 5,
		auth:  authz.NewWithAuthority(authz.NewMemberAuthority(owner)),
	}
}

func (p *Program) Render(cur realm, path string) string {
	return "fixture-render:" + path
}

func (p *Program) BountyCount() int64    { return p.Count }
func (p *Program) PayoutCount() int64    { return 9 }
func (p *Program) ModeratorCount() int64 { return 2 }
func (p *Program) Outline() string       { return "fixture-outline" }
func (p *Program) Authority() string     { return "fixture-authority" }
func (p *Program) IsModerator(addr address) bool {
	return addr == p.Owner
}
func (p *Program) GetModerators() []address { return []address{p.Owner} }
func (p *Program) GetBounty(id int64) (bt.Bounty, bool) {
	return bt.Bounty{
		ID:            id,
		Ref:           "fixture-ref",
		RecipientName: "fixture-user",
		Amount:        chain.Coins{{Denom: "ugnot", Amount: 1}},
		Status:        bt.StatusUnpaid,
	}, true
}
func (p *Program) ListBounties(offset, count int) []bt.Bounty {
	return []bt.Bounty{{ID: 77, Ref: "fixture-list"}}
}
func (p *Program) GetPayout(id int64) (bt.Payout, bool) {
	return bt.Payout{ID: id, Height: 88}, true
}
func (p *Program) ListPayouts(offset, count int) []bt.Payout {
	return []bt.Payout{{ID: 700}}
}
func (p *Program) AddBounty(_ int, rlm realm, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) (int64, error) {
	err := p.auth.DoByPrevious(0, rlm, "add_bounty", func() error {
		p.AddCalls++
		p.Count++
		return nil
	})
	if err != nil {
		return 0, err
	}
	return 600, nil
}
func (p *Program) UpdateBounty(_ int, rlm realm, id int64, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) error {
	return p.auth.DoByPrevious(0, rlm, "update_bounty", func() error {
		p.UpdateCalls++
		return nil
	})
}
func (p *Program) RemoveBounty(_ int, rlm realm, id int64) error {
	return p.auth.DoByPrevious(0, rlm, "remove_bounty", func() error {
		p.RemoveCalls++
		return nil
	})
}
func (p *Program) SetOutline(_ int, rlm realm, outline string) error {
	return p.auth.DoByPrevious(0, rlm, "set_outline", func() error {
		p.OutlineCalls++
		return nil
	})
}
func (p *Program) AddModerator(_ int, rlm realm, addr address) error {
	return p.auth.DoByPrevious(0, rlm, "add_moderator", func() error {
		p.AddModCalls++
		return nil
	})
}
func (p *Program) RemoveModerator(_ int, rlm realm, addr address) error {
	return p.auth.DoByPrevious(0, rlm, "remove_moderator", func() error {
		p.RemModCalls++
		return nil
	})
}
func (p *Program) TransferOwnership(_ int, rlm realm, newAuthority authz.Authority) error {
	if err := p.auth.Transfer(0, rlm, newAuthority); err != nil {
		return err
	}
	p.Owner = rlm.Previous().Address()
	return nil
}
func (p *Program) Payout(_ int, rlm realm, records []bt.Record) error {
	if err := p.auth.DoByPrevious(0, rlm, "payout", func() error {
		p.PayoutCalls++
		return nil
	}); err != nil {
		return err
	}
	if len(records) > 0 {
		b := banker.NewBanker(banker.BankerTypeRealmSend, rlm)
		b.SendCoins(rlm.Address(), records[0].Target, records[0].Amount)
	}
	return nil
}
func (p *Program) NewAddModeratorProposal(cur realm, addr address) any {
	return dao.NewProposalRequest("fixture-add-mod", "", nil)
}
func (p *Program) NewRemoveModeratorProposal(cur realm, addr address) any {
	return dao.NewProposalRequest("fixture-remove-mod", "", nil)
}
func (p *Program) NewPayoutProposal(cur realm, records []bt.Record) any {
	return dao.NewProposalRequest("fixture-payout", "", nil)
}
