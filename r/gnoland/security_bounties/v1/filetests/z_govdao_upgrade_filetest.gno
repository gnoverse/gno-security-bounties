// PKGPATH: gno.land/r/gnoland/security_bounties/v1/filetests/z_govdao_upgrade_filetest
package z_govdao_upgrade_filetest

import (
	"chain"
	"chain/banker"
	"strings"
	"testing"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/nt/testutils/v0"
	b "gno.land/r/gnoland/security_bounties/v1"
	fixture "gno.land/r/gnoland/security_bounties_fixture/v2"
	"gno.land/r/gov/dao"
	daoinit "gno.land/r/gov/dao/init/v0"
)

// tracker is the bounty realm under test.
const tracker = "gno.land/r/gnoland/security_bounties/v1"

// Shared test addresses for governance, moderation, and recipients.
var (
	// voter is the GovDAO voter test address.
	voter = testutils.TestAddress("voter")
	// mod is the bounty moderator test address.
	mod = testutils.TestAddress("moderator")
	// alice is the bounty recipient test address.
	alice = testutils.TestAddress("alice")
	// bank is the bounty realm's bank address.
	bank = chain.PackageAddress(tracker)
)

func init(cur realm) {
	daoinit.InitWithUsers(cross(cur), voter)
	testing.IssueCoins(bank, chain.Coins{{Denom: "ugnot", Amount: 100}})
}

func approve(cur realm, req dao.ProposalRequest) bool {
	id := dao.MustCreateProposal(cross(cur), req)
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, id))
	return dao.ExecuteOrRejectProposal(cross(cur), id)
}

func main(cur realm) {
	testing.SetOriginCaller(voter)
	upper := address(strings.ToUpper(mod.String()))
	println("moderator:", approve(cur, b.NewAddModeratorProposal(cross(cur), upper)), b.IsModerator(mod))
	testing.SetOriginCaller(mod)
	coins := chain.Coins{{Denom: "ugnot", Amount: 15}}
	id := b.AddBounty(cross(cur), "REF1", "", "", "", "alice", alice, coins)
	original, _ := b.GetBounty(id)
	records := []bt.Record{{ID: id, Target: alice, Amount: coins}}
	testing.SetOriginCaller(voter)
	pending := dao.MustCreateProposal(cross(cur), b.NewPayoutProposal(cross(cur), records))

	owner := chain.PackageAddress("gno.land/r/gov/dao")
	replacement := fixture.NewWithBounty(owner, original)
	req := b.NewSetUpgradeProposal(cross(cur), replacement)
	println("upgrade names owner:", strings.Contains(req.Description(), owner.String()))
	println("upgrade:", approve(cur, req))
	println("active:", b.Render(cross(cur), "bounties"))
	payment := b.NewPayoutProposal(cross(cur), records)
	println("post-upgrade payment:", approve(cur, payment))
	rec, _ := b.GetBounty(id)
	println("active payment:", string(rec.Status), b.PayoutCount())
	println("clear:", approve(cur, b.NewSetUpgradeProposal(cross(cur), nil)))

	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, pending))
	println("pending payment after clear:", dao.ExecuteOrRejectProposal(cross(cur), pending))
	rec, _ = b.GetBounty(id)
	p, ok := b.GetPayout(rec.PayoutID)
	println("after clear:", string(rec.Status), b.PayoutCount(), ok, p.Records[0].Target == alice)
	rb := banker.NewReadonlyBanker()
	println("balances:", rb.GetCoin(bank, "ugnot"), rb.GetCoin(alice, "ugnot"))
	testing.SetOriginCaller(mod)
	err := revive(func() { b.AddBounty(cross(cur), "", "", "", "", "alice", mod, coins) })
	println("binding preserved:", err != nil)
}

// Output:
// moderator: true true
// upgrade names owner: true
// upgrade: true
// active: fixture-render:bounties
// post-upgrade payment: true
// active payment: paid 1
// clear: true
// pending payment after clear: false
// after clear: paid 1 true true
// balances: 85 15
// binding preserved: true
