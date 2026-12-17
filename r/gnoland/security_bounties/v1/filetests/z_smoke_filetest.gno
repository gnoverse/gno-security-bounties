// PKGPATH: gno.land/r/gnoland/security_bounties/v1/filetests/z_smoke_filetest
//
// End-to-end smoke test:
//   - initialize GovDAO with a member and add two moderators via proposals;
//   - moderators create a batch of bounties (including multi-denom and an
//     initially address-less bounty), edit one, set an address, remove one;
//   - fund the realm bank;
//   - a GovDAO payout proposal is hot-swapped after creation and rejected;
//   - two GovDAO payouts then pay all remaining bounties in atomic batches;
//   - check recipient balances, realm bank balance, payout history, statuses,
//     immutability, and rendered pages.
package z_smoke_filetest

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

// Shared test addresses and actors for the smoke test.
var (
	// member is the GovDAO voter test address.
	member = testutils.TestAddress("smoke-member")
	// moderator1 is the first bounty moderator test address.
	moderator1 = testutils.TestAddress("smoke-mod-1")
	// moderator2 is the second bounty moderator test address.
	moderator2 = testutils.TestAddress("smoke-mod-2")
	// alice is a bounty recipient test address.
	alice = testutils.TestAddress("smoke-alice")
	// bob is a bounty recipient test address.
	bob = testutils.TestAddress("smoke-bob")
	// carol is a bounty recipient test address.
	carol = testutils.TestAddress("smoke-carol")
	// dave is a bounty recipient test address.
	dave = testutils.TestAddress("smoke-dave")
)

func must(cond bool, msg string) {
	if !cond {
		panic("SMOKE FAIL: " + msg)
	}
}

func init(cur realm) {
	daov3init.InitWithUsers(cross(cur), member)
}

func asMember(cur realm) {
	testing.SetOriginCaller(member)
	testing.SetRealm(testing.NewUserRealm(member))
}

func asModerator(cur realm, mod address) {
	testing.SetOriginCaller(mod)
	testing.SetRealm(testing.NewUserRealm(mod))
}

func payProposal(cur realm, records []bt.Record) dao.ProposalID {
	asMember(cur)
	req := bounties.NewPayoutProposal(cross(cur), records)
	return dao.MustCreateProposal(cross(cur), req)
}

func main(cur realm) {
	asMember(cur)

	// 1. Add two moderators through GovDAO proposals.
	req1 := bounties.NewAddModeratorProposal(cross(cur), moderator1)
	pid1 := dao.MustCreateProposal(cross(cur), req1)
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, pid1))
	must(dao.ExecuteProposal(cross(cur), pid1), "moderator1 proposal execution")

	req2 := bounties.NewAddModeratorProposal(cross(cur), moderator2)
	pid2 := dao.MustCreateProposal(cross(cur), req2)
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, pid2))
	must(dao.ExecuteProposal(cross(cur), pid2), "moderator2 proposal execution")
	must(bounties.IsModerator(moderator1) && bounties.IsModerator(moderator2), "both moderators set")
	println("moderators:", bounties.ModeratorCount())

	// 2. Create a batch of bounties.
	asModerator(cur, moderator1)
	id1 := bounties.AddBounty(cross(cur), "SMOKE-01", "Bounty one", "https://example.com/1", "n1", "alice", alice, chain.Coins{{Denom: "ugnot", Amount: 1500000}})
	id2 := bounties.AddBounty(cross(cur), "SMOKE-02", "Bounty two", "https://example.com/2", "n2", "bob", bob, chain.Coins{{Denom: "ugnot", Amount: 750000}})
	id3 := bounties.AddBounty(cross(cur), "SMOKE-03", "Bounty three", "https://example.com/3", "n3", "carol", carol, chain.Coins{
		{Denom: "uatom", Amount: 100000},
		{Denom: "ugnot", Amount: 2000000},
	})
	id4 := bounties.AddBounty(cross(cur), "SMOKE-04", "Bounty four", "https://example.com/4", "n4", "dave", dave, chain.Coins{{Denom: "ugnot", Amount: 500000}})
	id5 := bounties.AddBounty(cross(cur), "SMOKE-05", "Bounty five", "https://example.com/5", "n5", "alice", alice, chain.Coins{{Denom: "ugnot", Amount: 250000}})
	id6 := bounties.AddBounty(cross(cur), "SMOKE-06", "Bounty six", "https://example.com/6", "n6", "bob", bob, chain.Coins{{Denom: "ugnot", Amount: 1000000}})

	asModerator(cur, moderator2)
	id7 := bounties.AddBounty(cross(cur), "SMOKE-07", "Bounty seven", "https://example.com/7", "n7", "carol", carol, chain.Coins{
		{Denom: "ugnot", Amount: 300000},
		{Denom: "uatom", Amount: 50000},
	})
	id8 := bounties.AddBounty(cross(cur), "SMOKE-08", "Bounty eight", "https://example.com/8", "n8", "dave", dave, chain.Coins{{Denom: "ugnot", Amount: 1250000}})
	id9 := bounties.AddBounty(cross(cur), "SMOKE-09", "Bounty nine", "https://example.com/9", "n9", "alice", alice, chain.Coins{{Denom: "ugnot", Amount: 400000}})
	id10 := bounties.AddBounty(cross(cur), "SMOKE-10", "Bounty ten", "https://example.com/10", "n10", "bob", bob, chain.Coins{{Denom: "ugnot", Amount: 600000}})
	id11 := bounties.AddBounty(cross(cur), "SMOKE-11", "Bounty eleven (address set later)", "https://example.com/11", "n11", "dave-alt", address(""), chain.Coins{{Denom: "ugnot", Amount: 200000}})
	id12 := bounties.AddBounty(cross(cur), "SMOKE-12", "Bounty twelve (to remove)", "https://example.com/12", "n12", "carol", carol, chain.Coins{{Denom: "ugnot", Amount: 900000}})

	must(id1 == 1 && id2 == 2 && id3 == 3 && id4 == 4 && id5 == 5 && id6 == 6 &&
		id7 == 7 && id8 == 8 && id9 == 9 && id10 == 10 && id11 == 11 && id12 == 12, "sequential IDs")
	must(bounties.BountyCount() == 12, "12 bounties created")

	// 3. Moderator edits and removal while unpaid.
	asModerator(cur, moderator1)
	bounties.UpdateBounty(cross(cur), id4, "SMOKE-04", "Bounty four (edited)", "https://example.com/4", "edited", "dave", dave, chain.Coins{{Denom: "ugnot", Amount: 550000}})
	bounties.UpdateBounty(cross(cur), id11, "SMOKE-11", "Bounty eleven", "https://example.com/11", "address supplied", "dave-alt", dave, chain.Coins{{Denom: "ugnot", Amount: 200000}})
	bounties.RemoveBounty(cross(cur), id12)
	must(bounties.BountyCount() == 11, "11 live bounties after removal")
	must(!func() bool { _, ok := bounties.GetBounty(id12); return ok }(), "removed bounty gone")
	println("created 12, live after edit/remove:", bounties.BountyCount())

	// 4. Fund the realm bank and verify starting balances.
	testing.IssueCoins(chain.PackageAddress(realmPath), chain.Coins{
		{Denom: "ugnot", Amount: 20000000},
		{Denom: "uatom", Amount: 1000000},
	})
	rb := banker.NewReadonlyBanker()
	must(rb.GetCoin(chain.PackageAddress(realmPath), "ugnot") == 20000000, "realm ugnot funded")
	must(rb.GetCoin(chain.PackageAddress(realmPath), "uatom") == 1000000, "realm uatom funded")
	println("realm funded:", rb.GetCoin(chain.PackageAddress(realmPath), "ugnot"), "ugnot,", rb.GetCoin(chain.PackageAddress(realmPath), "uatom"), "uatom")

	// 5. Create a payout proposal for the first four bounties, then hot-swap
	// bounty 4's amount before execution: GovDAO execution must be rejected.
	rec1 := bt.Record{ID: id1, Target: alice, Amount: chain.Coins{{Denom: "ugnot", Amount: 1500000}}}
	rec2 := bt.Record{ID: id2, Target: bob, Amount: chain.Coins{{Denom: "ugnot", Amount: 750000}}}
	rec3 := bt.Record{ID: id3, Target: carol, Amount: chain.Coins{
		{Denom: "ugnot", Amount: 2000000},
		{Denom: "uatom", Amount: 100000},
	}}
	rec4Old := bt.Record{ID: id4, Target: dave, Amount: chain.Coins{{Denom: "ugnot", Amount: 550000}}}
	badPid := payProposal(cur, []bt.Record{rec1, rec2, rec3, rec4Old})

	asModerator(cur, moderator2)
	bounties.UpdateBounty(cross(cur), id4, "SMOKE-04", "Bounty four (hot-swapped)", "https://example.com/4", "edited", "dave", dave, chain.Coins{{Denom: "ugnot", Amount: 560000}})

	asMember(cur)
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, badPid))
	must(!dao.ExecuteOrRejectProposal(cross(cur), badPid), "hot-swapped payout rejected")
	must(bounties.PayoutCount() == 0, "no payout recorded after rejection")
	must(rb.GetCoin(alice, "ugnot") == 0 && rb.GetCoin(bob, "ugnot") == 0 && rb.GetCoin(carol, "ugnot") == 0 && rb.GetCoin(dave, "ugnot") == 0, "no recipient paid after rejection")
	must(rb.GetCoin(chain.PackageAddress(realmPath), "ugnot") == 20000000, "realm bank unchanged after rejection")
	println("hot-swap rejected:", bounties.PayoutCount() == 0)

	// 6. Fresh proposal matching the updated bounty 4 record; execute payout 1.
	testing.SetHeight(100)
	rec4 := bt.Record{ID: id4, Target: dave, Amount: chain.Coins{{Denom: "ugnot", Amount: 560000}}}
	good1 := payProposal(cur, []bt.Record{rec1, rec2, rec3, rec4})
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, good1))
	must(dao.ExecuteProposal(cross(cur), good1), "payout 1 execution")
	must(bounties.PayoutCount() == 1, "payout 1 recorded")
	must(rb.GetCoin(alice, "ugnot") == 1500000, "alice payout1")
	must(rb.GetCoin(bob, "ugnot") == 750000, "bob payout1")
	must(rb.GetCoin(carol, "ugnot") == 2000000, "carol ugnot payout1")
	must(rb.GetCoin(carol, "uatom") == 100000, "carol uatom payout1")
	must(rb.GetCoin(dave, "ugnot") == 560000, "dave payout1")
	must(rb.GetCoin(chain.PackageAddress(realmPath), "ugnot") == 15190000, "realm bank after payout1 ugnot")
	must(rb.GetCoin(chain.PackageAddress(realmPath), "uatom") == 900000, "realm bank after payout1 uatom")
	p1, ok := bounties.GetPayout(1)
	must(ok && p1.Height == 100 && len(p1.Records) == 4, "payout 1 record")
	for _, id := range []int64{id1, id2, id3, id4} {
		b, ok := bounties.GetBounty(id)
		must(ok && b.Status == bt.StatusPaid && b.PayoutID == 1 && b.PaidAt == 100, "bounty paid in payout1")
	}
	println("payout1 executed:", len(p1.Records), "bounties")

	// 7. Remaining bounties 5..11 paid in a second atomic batch.
	testing.SetHeight(200)
	remaining := []bt.Record{
		{ID: id5, Target: alice, Amount: chain.Coins{{Denom: "ugnot", Amount: 250000}}},
		{ID: id6, Target: bob, Amount: chain.Coins{{Denom: "ugnot", Amount: 1000000}}},
		{ID: id7, Target: carol, Amount: chain.Coins{
			{Denom: "ugnot", Amount: 300000},
			{Denom: "uatom", Amount: 50000},
		}},
		{ID: id8, Target: dave, Amount: chain.Coins{{Denom: "ugnot", Amount: 1250000}}},
		{ID: id9, Target: alice, Amount: chain.Coins{{Denom: "ugnot", Amount: 400000}}},
		{ID: id10, Target: bob, Amount: chain.Coins{{Denom: "ugnot", Amount: 600000}}},
		{ID: id11, Target: dave, Amount: chain.Coins{{Denom: "ugnot", Amount: 200000}}},
	}
	good2 := payProposal(cur, remaining)
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, good2))
	must(dao.ExecuteProposal(cross(cur), good2), "payout 2 execution")
	must(bounties.PayoutCount() == 2, "payout 2 recorded")
	p2, ok := bounties.GetPayout(2)
	must(ok && p2.Height == 200 && len(p2.Records) == 7, "payout 2 record")
	for _, id := range []int64{id5, id6, id7, id8, id9, id10, id11} {
		b, ok := bounties.GetBounty(id)
		must(ok && b.Status == bt.StatusPaid && b.PayoutID == 2 && b.PaidAt == 200, "bounty paid in payout2")
	}
	must(rb.GetCoin(alice, "ugnot") == 2150000, "alice final")
	must(rb.GetCoin(bob, "ugnot") == 2350000, "bob final")
	must(rb.GetCoin(carol, "ugnot") == 2300000, "carol final ugnot")
	must(rb.GetCoin(carol, "uatom") == 150000, "carol final uatom")
	must(rb.GetCoin(dave, "ugnot") == 2010000, "dave final")
	must(rb.GetCoin(chain.PackageAddress(realmPath), "ugnot") == 11190000, "realm bank final ugnot")
	must(rb.GetCoin(chain.PackageAddress(realmPath), "uatom") == 850000, "realm bank final uatom")
	println("payout2 executed:", len(p2.Records), "bounties")
	println("final balances:", rb.GetCoin(alice, "ugnot"), rb.GetCoin(bob, "ugnot"), rb.GetCoin(carol, "ugnot"), rb.GetCoin(dave, "ugnot"), "carol uatom:", rb.GetCoin(carol, "uatom"))
	println("final realm bank:", rb.GetCoin(chain.PackageAddress(realmPath), "ugnot"), "ugnot,", rb.GetCoin(chain.PackageAddress(realmPath), "uatom"), "uatom")

	// 8. Rendered pages reflect status, history, and pagination.
	home := bounties.Render(cross(cur), "")
	must(strings.Contains(home, "About the program"), "home outline")
	must(strings.Contains(home, "8810000ugnot"), "home paid total ugnot")
	must(strings.Contains(home, "150000uatom"), "home paid total uatom")
	bountiesPage1 := bounties.Render(cross(cur), "bounties")
	bountiesPage2 := bounties.Render(cross(cur), "bounties?page=2")
	must(strings.Contains(bountiesPage1, "Page 1 of 2"), "bounties page 1")
	must(strings.Contains(bountiesPage2, "Page 2 of 2") && strings.Contains(bountiesPage2, "bounties/1"), "bounties page 2")
	paidPage := bounties.Render(cross(cur), "bounties?status=paid")
	must(strings.Contains(paidPage, "Page 1 of 2") && strings.Contains(paidPage, "**Paid**"), "paid filter page")
	detail3 := bounties.Render(cross(cur), "bounties/3")
	must(strings.Contains(detail3, "**Paid.**") && strings.Contains(detail3, "payouts/1"), "bounty 3 detail")
	detail11 := bounties.Render(cross(cur), "bounties/11")
	must(strings.Contains(detail11, "**Paid.**") && strings.Contains(detail11, "payouts/2") && strings.Contains(detail11, dave.String()), "bounty 11 detail")
	must(strings.Contains(bounties.Render(cross(cur), "bounties/12"), "Bounty Not Found"), "removed bounty not found")
	payoutsPage := bounties.Render(cross(cur), "payouts")
	must(strings.Contains(payoutsPage, "payouts/1") && strings.Contains(payoutsPage, "payouts/2"), "payouts page links")
	payout1Page := bounties.Render(cross(cur), "payouts/1")
	must(strings.Contains(payout1Page, "bounties/1") && strings.Contains(payout1Page, "bounties/4"), "payout 1 page links")
	payout2Page := bounties.Render(cross(cur), "payouts/2")
	must(strings.Contains(payout2Page, "bounties/5") && strings.Contains(payout2Page, "bounties/11"), "payout 2 page links")
	must(len(bounties.ListPayouts(0, 10)) == 2, "payout list")
	must(strings.Contains(bounties.Render(cross(cur), "moderators"), moderator1.String()), "moderators page")
	println("render checks passed: true")
	println("smoke ok: true")
}

// Output:
// moderators: 2
// created 12, live after edit/remove: 11
// realm funded: 20000000 ugnot, 1000000 uatom
// hot-swap rejected: true
// payout1 executed: 4 bounties
// payout2 executed: 7 bounties
// final balances: 2150000 2350000 2300000 2010000 carol uatom: 150000
// final realm bank: 11190000 ugnot, 850000 uatom
// render checks passed: true
// smoke ok: true
