package security_bounties

import (
	"chain"
	"chain/banker"
	"strconv"
	"strings"
	"testing"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/moul/authz/v0"
	fixture "gno.land/r/gnoland/security_bounties_fixture/v2"
)

// TestCanonicalAuthorities verifies canonical address normalization and authority validation.
func TestCanonicalAuthorities(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	upper := address(strings.ToUpper(modAddr.String()))
	AddModerator(cross(cur), upper)
	if !IsModerator(modAddr) || !IsModerator(upper) || GetModerators()[0] != modAddr {
		t.Fatal("moderator address must be canonical")
	}
	expectPanic(t, cur, "duplicate address", func() { AddModerator(cross(cur), modAddr) })
	RemoveModerator(cross(cur), upper)
	if IsModerator(modAddr) {
		t.Fatal("uppercase moderator removal failed")
	}
	TransferOwnershipToAddress(cross(cur), address(strings.ToUpper(newOwner.String())))
	testing.SetRealm(testing.NewUserRealm(newOwner))
	AddModerator(cross(cur), modAddr)
	if !IsModerator(modAddr) || strings.Contains(Render(cross(cur), ""), "currently GovDAO") {
		t.Fatal("ownership change did not take effect")
	}
}

// TestOwnerRealmPaths verifies fully qualified owner realm path validation.
func TestOwnerRealmPaths(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	for _, path := range []string{"r/gov/dao", "/r/gov/dao", "gno.land/p/gov/dao", "gno.land/r/", "gno.land/r/gov//dao", "gno.land/r/gov/1dao", "gno.land/r/gov/dao_test", "gno.land/r/gov/foo--bar", "gno.land/r/" + strings.Repeat("a", 256)} {
		expectPanic(t, cur, path, func() { NewTransferOwnershipToRealmProposal(cross(cur), path) })
		expectPanic(t, cur, path, func() { TransferOwnershipToRealm(cross(cur), path) })
	}
	expectPanic(t, cur, "relative contract authority", func() {
		TransferOwnership(cross(cur), authz.NewContractAuthority("r/gov/dao", authPassThrough))
	})
	expectPanic(t, cur, "noncanonical member authority", func() {
		TransferOwnership(cross(cur), authz.NewMemberAuthority(address(strings.ToUpper(newOwner.String()))))
	})
	TransferOwnership(cross(cur), authz.NewContractAuthority(govDAORealmPath, authPassThrough))
	if !strings.Contains(Authority(), govDAORealmPath) {
		t.Fatal("expected fully qualified contract authority")
	}
}

// TestRecipientBinding verifies username-wide recipient address locking.
func TestRecipientBinding(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), ownerAddr)
	coins := chain.Coins{{Denom: "ugnot", Amount: 10}}
	fundTestRealm(chain.Coins{{Denom: "ugnot", Amount: 30}})
	a := AddBounty(cross(cur), "", "", "", "", "Alice", aliceAddr, coins)
	b := AddBounty(cross(cur), "", "", "", "", "alice", bobAddr, coins)
	c := AddBounty(cross(cur), "", "", "", "", "someone", bobAddr, coins)
	first := bt.Record{ID: a, Target: aliceAddr, Amount: coins}
	second := bt.Record{ID: b, Target: bobAddr, Amount: coins}
	expectPanic(t, cur, "conflicting targets in one batch", func() {
		Payout(cross(cur), []bt.Record{first, second})
	})
	if PayoutCount() != 0 || banker.NewReadonlyBanker().GetCoin(aliceAddr, "ugnot") != 0 {
		t.Fatal("failed batch changed state")
	}
	Payout(cross(cur), []bt.Record{first})
	expectPanic(t, cur, "existing unpaid record conflicts", func() {
		Payout(cross(cur), []bt.Record{{ID: c, Target: bobAddr, Amount: coins}, second})
	})
	expectPanic(t, cur, "proposal conflicts", func() { NewPayoutProposal(cross(cur), []bt.Record{second}) })
	expectPanic(t, cur, "create conflicts", func() { AddBounty(cross(cur), "", "", "", "", " alice ", bobAddr, coins) })
	expectPanic(t, cur, "rename conflicts", func() { UpdateBounty(cross(cur), c, "", "", "", "", "Alice", bobAddr, coins) })
	if PayoutCount() != 1 || banker.NewReadonlyBanker().GetCoin(bobAddr, "ugnot") != 0 {
		t.Fatal("failed batch transferred coins")
	}
	UpdateBounty(cross(cur), b, "", "", "", "", "alice", aliceAddr, coins)
	id := AddBounty(cross(cur), "", "", "", "", "alice", "", coins)
	rec, _ := GetBounty(id)
	if rec.RecipientAddr != aliceAddr {
		t.Fatal("missing address should use the existing binding")
	}
	Payout(cross(cur), []bt.Record{{ID: b, Target: aliceAddr, Amount: coins}, {ID: id, Target: aliceAddr, Amount: coins}})
	if banker.NewReadonlyBanker().GetCoin(aliceAddr, "ugnot") != 30 {
		t.Fatal("matching repeated payments failed")
	}
}

// TestNoSelfPayment verifies the realm rejects payouts to its own address.
func TestNoSelfPayment(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), ownerAddr)
	coins := chain.Coins{{Denom: "ugnot", Amount: 5}}
	fundTestRealm(coins)
	bank := chain.PackageAddress(realmPkgPath)
	id := AddBounty(cross(cur), "", "", "", "", "alice", aliceAddr, coins)
	for _, target := range []address{bank, address(strings.ToUpper(bank.String()))} {
		expectPanic(t, cur, "create with self", func() { AddBounty(cross(cur), "", "", "", "", "alice", target, coins) })
		expectPanic(t, cur, "edit to self", func() { UpdateBounty(cross(cur), id, "", "", "", "", "alice", target, coins) })
	}
	// Execution must also guard a record entered before the fix.
	getBountyRec(id).recipientAddr = bank
	records := []bt.Record{{ID: id, Target: bank, Amount: coins}}
	expectPanic(t, cur, "self-payment proposal", func() { NewPayoutProposal(cross(cur), records) })
	expectPanic(t, cur, "self-payment", func() { Payout(cross(cur), records) })
	if getBountyRec(id).paid || PayoutCount() != 0 || banker.NewReadonlyBanker().GetCoin(bank, "ugnot") != 5 {
		t.Fatal("self-payment changed state")
	}
}

// TestSummaryAndLongDenominations verifies 256-bit totals and long coin-set event handling.
func TestSummaryAndLongDenominations(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), ownerAddr)
	large := chain.Coins{{Denom: "ugnot", Amount: 5000000000000000000}}
	for i := 0; i < 4; i++ {
		AddBounty(cross(cur), "", "", "", "", "alice", aliceAddr, large)
	}
	if !strings.Contains(Render(cross(cur), ""), "20000000000000000000ugnot") {
		t.Fatal("incorrect total above uint64")
	}
	RemoveBounty(cross(cur), 1)
	coins := make(chain.Coins, 16)
	path := "gno.land/r/team/" + strings.Repeat("credits/", 29) + "points"
	for i := range coins {
		coins[i] = chain.NewCoin(chain.CoinDenom(path, "coin"+strconv.Itoa(i+10)), 1)
	}
	if len(coins.String()) <= 4096 {
		t.Fatal("fixture too short")
	}
	id := AddBounty(cross(cur), "", "", "", "", "alice", aliceAddr, coins)
	UpdateBounty(cross(cur), 2, "", "", "", "", "alice", aliceAddr, coins)
	if !strings.Contains(Render(cross(cur), ""), "10000000000000000000ugnot") {
		t.Fatal("remove/update did not adjust summary")
	}
	fundTestRealm(coins)
	Payout(cross(cur), []bt.Record{{ID: id, Target: aliceAddr, Amount: coins}})
	p, ok := GetPayout(1)
	if !ok || !coinsEqual(p.Records[0].Amount, coins) {
		t.Fatal("missing long payout")
	}
}

// TestUpgradeDescription verifies upgrade descriptions identify different configurations.
func TestUpgradeDescription(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	a := NewSetUpgradeProposal(cross(cur), fixture.New(ownerAddr))
	b := NewSetUpgradeProposal(cross(cur), fixture.New(newOwner))
	if a.Description() == b.Description() || !strings.Contains(a.Description(), "gno.land/r/gnoland/security_bounties_fixture/v2") || !strings.Contains(a.Description(), ownerAddr.String()) {
		t.Fatal("upgrade does not identify the implementation and its configuration")
	}
}

// TestBountyListLineBreak verifies list items hard-break between the status/ref
// line and the recipient/amount line.
func TestBountyListLineBreak(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), ownerAddr)
	AddBounty(cross(cur), "refline", "Line break test", "", "", "alice", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 10}})
	list := Render(cross(cur), "bounties")
	if !strings.Contains(list, "Status: **Unpaid** · Ref: refline  \nRecipient: ") {
		t.Fatalf("list item missing explicit line break: %q", list)
	}
}

// TestIndexedPages verifies status indexes and paginated rendering.
func TestIndexedPages(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), ownerAddr)
	fundTestRealm(chain.Coins{{Denom: "ugnot", Amount: 100}})
	coins := chain.Coins{{Denom: "ugnot", Amount: 1}}
	for i := 1; i <= 36; i++ {
		AddBounty(cross(cur), "", "", "", "", "alice", aliceAddr, coins)
	}
	for _, id := range []int64{2, 11, 26, 35} {
		RemoveBounty(cross(cur), id)
	}
	for id := int64(2); id <= 36; id += 2 {
		if _, ok := GetBounty(id); ok {
			Payout(cross(cur), []bt.Record{{ID: id, Target: aliceAddr, Amount: coins}})
		}
	}
	for _, page := range []struct {
		path string
		want []int
	}{
		{"bounties?page=4", []int{3, 1}},
		{"bounties?status=paid&page=2", []int{14, 12, 10, 8, 6, 4}},
		{"bounties?status=unpaid&page=2", []int{13, 9, 7, 5, 3, 1}},
		{"payouts?page=2", []int{6, 5, 4, 3, 2, 1}},
	} {
		rows := strings.Split(Render(cross(cur), page.path), "### ")[1:]
		if len(rows) != len(page.want) {
			t.Fatalf("%s: wrong row count: %d", page.path, len(rows))
		}
		for i, id := range page.want {
			if !strings.Contains(rows[i], "/"+strconv.Itoa(id)+"?") {
				t.Fatalf("%s: wrong row %d: %s", page.path, i, rows[i])
			}
		}
	}
	if !strings.Contains(Render(cross(cur), "payouts/2?page=2"), ":payouts?page=2") {
		t.Fatal("lost payout page")
	}
	if strings.Count(Render(cross(cur), ""), "16ugnot") != 2 {
		t.Fatal("expected 16ugnot in each status")
	}
}
