// PKGPATH: gno.land/r/gnoland/security_bounties/v1/filetests/z_govdao_payout_filetest
package z_govdao_payout_filetest

import (
	"chain"
	"chain/banker"
	"strings"
	"testing"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/nt/testutils/v0"
	bounties "gno.land/r/gnoland/security_bounties/v1"
	"gno.land/r/gov/dao"
	daov3init "gno.land/r/gov/dao/init/v0"
)

// realmPath is the bounty realm under test.
const realmPath = "gno.land/r/gnoland/security_bounties/v1"

// Shared test addresses for governance and bounty actors.
var (
	// member is the GovDAO voter test address.
	member = testutils.TestAddress("member")
	// moderator is the bounty moderator test address.
	moderator = testutils.TestAddress("moderator")
	// alice is a bounty recipient test address.
	alice = testutils.TestAddress("alice")
	// bob is a bounty recipient test address.
	bob = testutils.TestAddress("bob")
)

func init(cur realm) {
	daov3init.InitWithUsers(cross(cur), member)
	testing.IssueCoins(chain.PackageAddress(realmPath), chain.Coins{{Denom: "ugnot", Amount: 1000}})
}

func main(cur realm) {
	// GovDAO member adds a moderator through a proposal.
	testing.SetOriginCaller(member)
	testing.SetRealm(testing.NewUserRealm(member))

	addReq := bounties.NewAddModeratorProposal(cross(cur), moderator)
	println("add mod title:", addReq.Title())
	addPid := dao.MustCreateProposal(cross(cur), addReq)
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, addPid))
	println("add mod executed:", dao.ExecuteProposal(cross(cur), addPid))
	println("is moderator:", bounties.IsModerator(moderator))

	// Moderator writes two bounty records.
	testing.SetOriginCaller(moderator)
	testing.SetRealm(testing.NewUserRealm(moderator))
	id1 := bounties.AddBounty(cross(cur),
		"GHSA-aaaa-bbbb-cccc",
		"Advisory one",
		"https://example.com/1",
		"Reported externally",
		"alice",
		alice,
		chain.Coins{{Denom: "ugnot", Amount: 150}},
	)
	id2 := bounties.AddBounty(cross(cur),
		"GHSA-dddd-eeee-ffff",
		"Advisory two",
		"https://example.com/2",
		"Reported externally",
		"bob",
		bob,
		chain.Coins{{Denom: "ugnot", Amount: 60}},
	)
	println("bounty ids:", id1, id2)
	println("bounty count:", bounties.BountyCount())

	// GovDAO member creates a payout proposal matching current records.
	testing.SetOriginCaller(member)
	testing.SetRealm(testing.NewUserRealm(member))
	badReq := bounties.NewPayoutProposal(cross(cur), []bt.Record{
		{ID: id1, Target: alice, Amount: chain.Coins{{Denom: "ugnot", Amount: 150}}},
		{ID: id2, Target: bob, Amount: chain.Coins{{Denom: "ugnot", Amount: 60}}},
	})
	println("payout proposal title:", badReq.Title())
	println("description mentions amount:", strings.Contains(badReq.Description(), "60ugnot"))
	badPid := dao.MustCreateProposal(cross(cur), badReq)

	// Moderator changes the bounty amount after the proposal was created.
	testing.SetOriginCaller(moderator)
	testing.SetRealm(testing.NewUserRealm(moderator))
	bounties.UpdateBounty(cross(cur), id2,
		"GHSA-dddd-eeee-ffff",
		"Advisory two",
		"https://example.com/2",
		"Reported externally",
		"bob",
		bob,
		chain.Coins{{Denom: "ugnot", Amount: 61}},
	)

	// Vote and execute: the hot-swapped data no longer matches, so the
	// proposal is rejected and no coins or statuses move.
	testing.SetOriginCaller(member)
	testing.SetRealm(testing.NewUserRealm(member))
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, badPid))
	println("hot-swap payout accepted:", dao.ExecuteOrRejectProposal(cross(cur), badPid))
	b1, _ := bounties.GetBounty(id1)
	b2, _ := bounties.GetBounty(id2)
	println("both still unpaid:", b1.Status == bt.StatusUnpaid && b2.Status == bt.StatusUnpaid)
	println("payouts after reject:", bounties.PayoutCount())
	println("alice balance after reject:", banker.NewReadonlyBanker().GetCoin(alice, "ugnot"))
	println("realm balance after reject:", banker.NewReadonlyBanker().GetCoin(chain.PackageAddress(realmPath), "ugnot"))

	// A fresh proposal matching the current records pays both atomically.
	testing.SetHeight(42)
	goodReq := bounties.NewPayoutProposal(cross(cur), []bt.Record{
		{ID: id1, Target: alice, Amount: chain.Coins{{Denom: "ugnot", Amount: 150}}},
		{ID: id2, Target: bob, Amount: chain.Coins{{Denom: "ugnot", Amount: 61}}},
	})
	println("proposal explains metadata:", strings.Contains(goodReq.Description(), "editing a name or other descriptive field alone does not cancel payment"))
	goodPid := dao.MustCreateProposal(cross(cur), goodReq)
	// A correction to the display name preserves the approved ID, address and amount.
	testing.SetOriginCaller(moderator)
	testing.SetRealm(testing.NewUserRealm(moderator))
	bounties.UpdateBounty(cross(cur), id1, "GHSA-aaaa-bbbb-cccc", "Advisory one", "https://example.com/1", "Reported externally", "alice-corrected", alice, chain.Coins{{Denom: "ugnot", Amount: 150}})
	testing.SetOriginCaller(member)
	testing.SetRealm(testing.NewUserRealm(member))
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, goodPid))
	println("payout executed:", dao.ExecuteProposal(cross(cur), goodPid))

	b1, _ = bounties.GetBounty(id1)
	b2, _ = bounties.GetBounty(id2)
	println("b1 paid:", b1.Status == bt.StatusPaid, b1.PaidAt, b1.PayoutID, b1.PaidTo == alice)
	println("b2 paid:", b2.Status == bt.StatusPaid, b2.PaidAt, b2.PayoutID, b2.PaidTo == bob)
	println("payout count:", bounties.PayoutCount())
	println("alice balance:", banker.NewReadonlyBanker().GetCoin(alice, "ugnot"))
	println("bob balance:", banker.NewReadonlyBanker().GetCoin(bob, "ugnot"))
	println("realm balance:", banker.NewReadonlyBanker().GetCoin(chain.PackageAddress(realmPath), "ugnot"))

	p, ok := bounties.GetPayout(1)
	println("payout record:", ok, p.Height, len(p.Records))

	home := bounties.Render(cross(cur), "")
	println("home has outline:", strings.Contains(home, "About the program"))
	paidPage := bounties.Render(cross(cur), "bounties?status=paid")
	println("paid page lists id1:", strings.Contains(paidPage, "bounties/1"))
	println("paid page lists id2:", strings.Contains(paidPage, "bounties/2"))
	detail := bounties.Render(cross(cur), "bounties/1")
	println("detail shows paid:", strings.Contains(detail, "**Paid.**"))
	println("detail links payout:", strings.Contains(detail, "payouts/1"))
	payoutPage := bounties.Render(cross(cur), "payouts/1")
	println("payout page lists bounties:", strings.Contains(payoutPage, "bounties/1") && strings.Contains(payoutPage, "bounties/2"))

	// Governing proposal for upgrade control and ownership transfer.
	upReq := bounties.NewSetUpgradeProposal(cross(cur), nil)
	upPid := dao.MustCreateProposal(cross(cur), upReq)
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, upPid))
	println("upgrade clear executed:", dao.ExecuteProposal(cross(cur), upPid))

	newOwner := testutils.TestAddress("new-owner")
	trReq := bounties.NewTransferOwnershipToAddressProposal(cross(cur), newOwner)
	trPid := dao.MustCreateProposal(cross(cur), trReq)
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, trPid))
	println("ownership transfer executed:", dao.ExecuteProposal(cross(cur), trPid))
	testing.SetOriginCaller(newOwner)
	testing.SetRealm(testing.NewUserRealm(newOwner))
	bounties.AddModerator(cross(cur), newOwner)
	println("new owner acts:", bounties.IsModerator(newOwner))
	println("authority updated:", strings.Contains(bounties.Authority(), newOwner.String()))
}

// Output:
// add mod title: Add Security Bounties Moderator
// add mod executed: true
// is moderator: true
// bounty ids: 1 2
// bounty count: 2
// payout proposal title: Pay Security Bounties
// description mentions amount: true
// hot-swap payout accepted: false
// both still unpaid: true
// payouts after reject: 0
// alice balance after reject: 0
// realm balance after reject: 1000
// proposal explains metadata: true
// payout executed: true
// b1 paid: true 42 1 true
// b2 paid: true 42 1 true
// payout count: 1
// alice balance: 150
// bob balance: 61
// realm balance: 789
// payout record: true 42 2
// home has outline: true
// paid page lists id1: true
// paid page lists id2: true
// detail shows paid: true
// detail links payout: true
// payout page lists bounties: true
// upgrade clear executed: true
// ownership transfer executed: true
// new owner acts: true
// authority updated: true
