package security_bounties

import (
	"chain"
	"chain/banker"
	"strings"
	"testing"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/moul/addrset/v0"
	"gno.land/p/moul/authz/v0"
	"gno.land/p/nt/bptree/v0"
	"gno.land/p/nt/testutils/v0"
	"gno.land/p/nt/uassert/v0"
	fixture "gno.land/r/gnoland/security_bounties_fixture/v2"
)

// Shared test identities and default actors used across unit tests.
var (
	// ownerAddr is the initial owner test address.
	ownerAddr = testutils.TestAddress("owner")
	// newOwner is the replacement owner test address.
	newOwner = testutils.TestAddress("new-owner")
	// modAddr is the moderator test address.
	modAddr = testutils.TestAddress("moderator")
	// aliceAddr is the alice test recipient address.
	aliceAddr = testutils.TestAddress("alice")
	// bobAddr is the bob test recipient address.
	bobAddr = testutils.TestAddress("bob")
	// carolAddr is the carol test recipient address.
	carolAddr = testutils.TestAddress("carol")
	// stranger is an unauthorized test address.
	stranger = testutils.TestAddress("stranger")
)

func resetTestState() {
	bounties = bptree.NewBPTree32()
	payouts = bptree.NewBPTree32()
	recipientAddresses = bptree.NewBPTree32()
	unpaidIndex = bountyIndex{}
	paidIndex = bountyIndex{}
	moderators = addrset.Set{}
	nextBountyID = 1
	nextPayoutID = 1
	outline = defaultOutline
	upgraded = nil
	auth = authz.NewWithAuthority(authz.NewMemberAuthority(ownerAddr))
}

func expectPanic(t *testing.T, rlm realm, label string, fn func()) {
	uassert.AbortsContains(t, rlm, "", fn, label)
}

func fundTestRealm(coins chain.Coins) {
	testing.IssueCoins(chain.PackageAddress(realmPkgPath), coins)
}

// TestModeratorAndBountyLifecycle exercises moderator authorization, validation,
// edits, removal, and ID monotonicity.
func TestModeratorAndBountyLifecycle(cur realm, t *testing.T) {
	resetTestState()

	// Owner adds moderator.
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), modAddr)
	if !IsModerator(modAddr) || ModeratorCount() != 1 {
		t.Fatalf("moderator not added")
	}
	if len(GetModerators()) != 1 || GetModerators()[0] != modAddr {
		t.Fatalf("GetModerators mismatch")
	}

	// Non-owner cannot add/remove moderators.
	testing.SetRealm(testing.NewUserRealm(stranger))
	expectPanic(t, cur, "non-owner AddModerator", func() {
		AddModerator(cross(cur), stranger)
	})
	expectPanic(t, cur, "non-owner RemoveModerator", func() {
		RemoveModerator(cross(cur), modAddr)
	})

	// Moderator adds a bounty with unsorted coin input.
	amount := chain.Coins{
		{Denom: "ugnot", Amount: 100},
		{Denom: "uatom", Amount: 3},
	}
	testing.SetRealm(testing.NewUserRealm(modAddr))
	id := AddBounty(cross(cur),
		"GHSA-1111-2222-3333",
		"First title",
		"https://example.com/advisory",
		"some notes",
		"alice",
		aliceAddr,
		amount,
	)
	if id != 1 {
		t.Fatalf("expected bounty ID 1, got %d", id)
	}
	if BountyCount() != 1 {
		t.Fatalf("expected count 1, got %d", BountyCount())
	}
	b, ok := GetBounty(id)
	if !ok {
		t.Fatalf("bounty not found")
	}
	if b.Status != bt.StatusUnpaid || b.PaidAt != 0 || b.PayoutID != 0 || b.PaidTo != "" {
		t.Fatalf("unexpected initial payment fields: %+v", b)
	}
	if b.RecipientName != "alice" || b.RecipientAddr != aliceAddr || b.Ref != "GHSA-1111-2222-3333" {
		t.Fatalf("unexpected bounty fields: %+v", b)
	}
	if len(b.Amount) != 2 || b.Amount[0].Denom != "uatom" || b.Amount[0].Amount != 3 ||
		b.Amount[1].Denom != "ugnot" || b.Amount[1].Amount != 100 {
		t.Fatalf("expected sorted coins, got %v", b.Amount)
	}
	if list := ListBounties(0, 10); len(list) != 1 || list[0].ID != 1 {
		t.Fatalf("ListBounties mismatch: %v", list)
	}
	if list := ListBounties(-1, 0); len(list) != 0 {
		t.Fatalf("expected empty list for count 0")
	}

	// Non-moderator cannot write bounties or outline.
	testing.SetRealm(testing.NewUserRealm(aliceAddr))
	expectPanic(t, cur, "non-mod AddBounty", func() {
		AddBounty(cross(cur), "x", "x", "", "", "a", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 1}})
	})
	expectPanic(t, cur, "non-mod UpdateBounty", func() {
		UpdateBounty(cross(cur), id, "x", "x", "", "", "a", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 1}})
	})
	expectPanic(t, cur, "non-mod RemoveBounty", func() {
		RemoveBounty(cross(cur), id)
	})
	expectPanic(t, cur, "non-mod SetOutline", func() {
		SetOutline(cross(cur), "hacked")
	})

	// Moderator updates fields and recipient address before payment.
	testing.SetRealm(testing.NewUserRealm(modAddr))
	UpdateBounty(cross(cur), id,
		"GHSA-4444-5555-6666",
		"Updated title",
		"https://example.com/updated",
		"updated notes",
		"alice2",
		bobAddr,
		chain.Coins{{Denom: "ugnot", Amount: 42}},
	)
	b, _ = GetBounty(id)
	if b.Ref != "GHSA-4444-5555-6666" || b.Title != "Updated title" ||
		b.RecipientName != "alice2" || b.RecipientAddr != bobAddr ||
		len(b.Amount) != 1 || b.Amount[0].Amount != 42 {
		t.Fatalf("update did not stick: %+v", b)
	}
	SetOutline(cross(cur), "## Custom outline")
	if Outline() != "## Custom outline" {
		t.Fatalf("outline not updated")
	}
	if !strings.Contains(Render(cross(cur), ""), "Custom outline") {
		t.Fatalf("render does not show updated outline")
	}

	// Validation failures.
	testing.SetRealm(testing.NewUserRealm(modAddr))
	expectPanic(t, cur, "empty recipient name", func() {
		AddBounty(cross(cur), "", "", "", "", "  ", address(""), chain.Coins{{Denom: "ugnot", Amount: 1}})
	})
	expectPanic(t, cur, "invalid recipient address", func() {
		AddBounty(cross(cur), "", "", "", "", "u", address("g1invalid"), chain.Coins{{Denom: "ugnot", Amount: 1}})
	})
	expectPanic(t, cur, "zero amount", func() {
		AddBounty(cross(cur), "", "", "", "", "u", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 0}})
	})
	expectPanic(t, cur, "negative amount", func() {
		AddBounty(cross(cur), "", "", "", "", "u", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: -5}})
	})
	expectPanic(t, cur, "empty amount", func() {
		AddBounty(cross(cur), "", "", "", "", "u", aliceAddr, chain.Coins{})
	})
	expectPanic(t, cur, "duplicate denom", func() {
		AddBounty(cross(cur), "", "", "", "", "u", aliceAddr, chain.Coins{
			{Denom: "ugnot", Amount: 1},
			{Denom: "ugnot", Amount: 2},
		})
	})
	expectPanic(t, cur, "invalid denom", func() {
		AddBounty(cross(cur), "", "", "", "", "u", aliceAddr, chain.Coins{{Denom: "UGNOT", Amount: 1}})
	})
	expectPanic(t, cur, "unknown bounty update", func() {
		UpdateBounty(cross(cur), 999, "", "", "", "", "u", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 1}})
	})

	// A bounty may have no address yet.
	id2 := AddBounty(cross(cur), "ref2", "", "", "", "bob", address(""), chain.Coins{{Denom: "ugnot", Amount: 5}})
	if id2 != 2 {
		t.Fatalf("expected next ID 2, got %d", id2)
	}

	// Remove unpaid bounty; ID sequence advances, never reused.
	RemoveBounty(cross(cur), id)
	if _, ok := GetBounty(id); ok {
		t.Fatalf("bounty still present after removal")
	}
	id3 := AddBounty(cross(cur), "ref3", "", "", "", "carol", carolAddr, chain.Coins{{Denom: "ugnot", Amount: 7}})
	if id3 != 3 {
		t.Fatalf("expected next ID 3, got %d", id3)
	}
	if BountyCount() != 2 {
		t.Fatalf("expected 2 live bounties, got %d", BountyCount())
	}
}

// TestPayoutFlow exercises atomic payout validation, balances, payout history,
// paid-bounty immutability, and subset payouts.
func TestPayoutFlow(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), modAddr)

	// Fund the realm bank.
	fundTestRealm(chain.Coins{
		{Denom: "ugnot", Amount: 1000},
		{Denom: "uatom", Amount: 100},
	})
	testing.SetHeight(77)

	testing.SetRealm(testing.NewUserRealm(modAddr))
	id1 := AddBounty(cross(cur), "ref1", "", "", "", "alice", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 100}})
	id2 := AddBounty(cross(cur), "ref2", "", "", "", "bob", bobAddr, chain.Coins{{Denom: "ugnot", Amount: 40}})
	id3 := AddBounty(cross(cur), "ref3", "", "", "", "carol", carolAddr, chain.Coins{{Denom: "uatom", Amount: 10}})
	id4 := AddBounty(cross(cur), "ref4", "", "", "", "noaddr", address(""), chain.Coins{{Denom: "ugnot", Amount: 7}})
	// Multi-denom bounty; its stored amount will be sorted uatom then ugnot.
	id5 := AddBounty(cross(cur), "ref5", "", "", "", "alice", aliceAddr, chain.Coins{
		{Denom: "ugnot", Amount: 5},
		{Denom: "uatom", Amount: 10},
	})
	// Bounty larger than bank balance (for insufficient balance test).
	id6 := AddBounty(cross(cur), "ref6", "", "", "", "bob", bobAddr, chain.Coins{{Denom: "ugnot", Amount: 5000}})

	// Unauthorized payout.
	testing.SetRealm(testing.NewUserRealm(stranger))
	expectPanic(t, cur, "unauthorized Payout", func() {
		Payout(cross(cur), []bt.Record{{ID: id1, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 100}}}})
	})

	testing.SetRealm(testing.NewUserRealm(ownerAddr))

	// Mismatches abort before any movement.
	expectPanic(t, cur, "empty payout", func() {
		Payout(cross(cur), []bt.Record{})
	})
	expectPanic(t, cur, "wrong target", func() {
		Payout(cross(cur), []bt.Record{{ID: id1, Target: bobAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 100}}}})
	})
	expectPanic(t, cur, "wrong amount", func() {
		Payout(cross(cur), []bt.Record{{ID: id1, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 99}}}})
	})
	expectPanic(t, cur, "unknown ID", func() {
		Payout(cross(cur), []bt.Record{{ID: 999, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 100}}}})
	})
	expectPanic(t, cur, "duplicate ID", func() {
		Payout(cross(cur), []bt.Record{
			{ID: id1, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 100}}},
			{ID: id1, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 100}}},
		})
	})
	expectPanic(t, cur, "no payout address", func() {
		Payout(cross(cur), []bt.Record{{ID: id4, Target: address(""), Amount: chain.Coins{{Denom: "ugnot", Amount: 7}}}})
	})
	expectPanic(t, cur, "insufficient balance", func() {
		Payout(cross(cur), []bt.Record{{ID: id6, Target: bobAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 5000}}}})
	})

	// Nothing moved after all failed attempts.
	if b, _ := GetBounty(id1); b.Status != bt.StatusUnpaid || b.PayoutID != 0 {
		t.Fatalf("failed payout mutated bounty")
	}
	if PayoutCount() != 0 {
		t.Fatalf("failed payout recorded history")
	}
	if got := banker.NewReadonlyBanker().GetCoin(aliceAddr, "ugnot"); got != 0 {
		t.Fatalf("alice balance changed: %d", got)
	}
	if got := banker.NewReadonlyBanker().GetCoin(chain.PackageAddress(realmPkgPath), "ugnot"); got != 1000 {
		t.Fatalf("realm balance changed: %d", got)
	}

	// Successful atomic subset payout (id1 + id2 + id5), with multi-denom in
	// reverse denom order to prove matching is set-based.
	Payout(cross(cur), []bt.Record{
		{ID: id1, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 100}}},
		{ID: id2, Target: bobAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 40}}},
		{ID: id5, Target: aliceAddr, Amount: chain.Coins{
			{Denom: "ugnot", Amount: 5},
			{Denom: "uatom", Amount: 10},
		}},
	})
	if PayoutCount() != 1 {
		t.Fatalf("expected 1 payout, got %d", PayoutCount())
	}
	p, ok := GetPayout(1)
	if !ok || p.Height != 77 || len(p.Records) != 3 {
		t.Fatalf("bad payout record: %+v ok=%v", p, ok)
	}
	for _, pair := range []struct {
		id     int64
		target address
		denom  string
		amount int64
	}{
		{id1, aliceAddr, "ugnot", 100},
		{id2, bobAddr, "ugnot", 40},
		{id5, aliceAddr, "ugnot", 5},
		{id5, aliceAddr, "uatom", 10},
	} {
		b, ok := GetBounty(pair.id)
		if !ok || b.Status != bt.StatusPaid || b.PaidAt != 77 || b.PaidTo != pair.target || b.PayoutID != 1 {
			t.Fatalf("bad paid bounty %d: %+v", pair.id, b)
		}
	}
	if got := banker.NewReadonlyBanker().GetCoin(aliceAddr, "ugnot"); got != 105 {
		t.Fatalf("alice ugnot balance = %d", got)
	}
	if got := banker.NewReadonlyBanker().GetCoin(aliceAddr, "uatom"); got != 10 {
		t.Fatalf("alice uatom balance = %d", got)
	}
	if got := banker.NewReadonlyBanker().GetCoin(bobAddr, "ugnot"); got != 40 {
		t.Fatalf("bob ugnot balance = %d", got)
	}
	if got := banker.NewReadonlyBanker().GetCoin(chain.PackageAddress(realmPkgPath), "ugnot"); got != 855 {
		t.Fatalf("realm ugnot balance = %d", got)
	}
	if got := banker.NewReadonlyBanker().GetCoin(chain.PackageAddress(realmPkgPath), "uatom"); got != 90 {
		t.Fatalf("realm uatom balance = %d", got)
	}

	// Paid bounties are immutable.
	testing.SetRealm(testing.NewUserRealm(modAddr))
	expectPanic(t, cur, "update paid bounty", func() {
		UpdateBounty(cross(cur), id1, "x", "x", "", "", "a", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 1}})
	})
	expectPanic(t, cur, "remove paid bounty", func() {
		RemoveBounty(cross(cur), id1)
	})

	// Repaying is rejected.
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	expectPanic(t, cur, "double payout", func() {
		Payout(cross(cur), []bt.Record{{ID: id1, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 100}}}})
	})

	// Pay remaining bounty id3 (uatom).
	Payout(cross(cur), []bt.Record{{ID: id3, Target: carolAddr, Amount: chain.Coins{{Denom: "uatom", Amount: 10}}}})
	if PayoutCount() != 2 {
		t.Fatalf("expected 2 payouts, got %d", PayoutCount())
	}
	b3, _ := GetBounty(id3)
	if b3.Status != bt.StatusPaid || b3.PayoutID != 2 || b3.PaidAt != 77 {
		t.Fatalf("id3 not paid in second payout: %+v", b3)
	}
	if got := banker.NewReadonlyBanker().GetCoin(carolAddr, "uatom"); got != 10 {
		t.Fatalf("carol uatom = %d", got)
	}
	if l := ListPayouts(0, 10); len(l) != 2 || l[0].ID != 1 || l[1].ID != 2 {
		t.Fatalf("ListPayouts mismatch: %+v", l)
	}
	if l := ListPayouts(1, 10); len(l) != 1 || l[0].ID != 2 {
		t.Fatalf("ListPayouts offset mismatch: %+v", l)
	}
}

// TestOwnershipAndProposals exercises ownership transfers and proposal builders.
func TestOwnershipAndProposals(cur realm, t *testing.T) {
	resetTestState()

	// Owners are required to change moderators or transfer ownership.
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), modAddr)
	if !IsModerator(modAddr) {
		t.Fatalf("moderator not added")
	}

	// Proposal builders do not mutate state on creation.
	testing.SetRealm(testing.NewUserRealm(stranger))
	req := NewAddModeratorProposal(cross(cur), stranger)
	if req.Title() == "" {
		t.Fatalf("empty proposal title")
	}
	if IsModerator(stranger) {
		t.Fatalf("proposal builder mutated state")
	}
	treq := NewTransferOwnershipToAddressProposal(cross(cur), newOwner)
	if treq.Title() == "" {
		t.Fatalf("empty transfer proposal title")
	}
	// Still owned by ownerAddr: stranger still cannot add moderator.
	expectPanic(t, cur, "stranger still unauthorized", func() {
		AddModerator(cross(cur), stranger)
	})
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	if !IsModerator(modAddr) {
		t.Fatalf("moderator disappeared")
	}

	// Transfer ownership to a member address.
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	TransferOwnershipToAddress(cross(cur), newOwner)
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	expectPanic(t, cur, "old owner after transfer", func() {
		AddModerator(cross(cur), stranger)
	})
	testing.SetRealm(testing.NewUserRealm(newOwner))
	AddModerator(cross(cur), newOwner)
	if !IsModerator(newOwner) {
		t.Fatalf("new owner could not act")
	}
	if !strings.Contains(Authority(), newOwner.String()) {
		t.Fatalf("authority does not mention new owner: %s", Authority())
	}

	// Transfer ownership to a realm path authority.
	TransferOwnershipToRealm(cross(cur), "gno.land/r/some/dao")
	testing.SetRealm(testing.NewUserRealm(newOwner))
	expectPanic(t, cur, "member owner after realm transfer", func() {
		AddModerator(cross(cur), stranger)
	})
	if !strings.Contains(Authority(), "gno.land/r/some/dao") {
		t.Fatalf("authority does not mention new realm: %s", Authority())
	}
}

// --- upgrade routing test mock ---

// mockProgram is an in-package BountyProgram test double that records routed
// calls and supports proxy-bank payouts.
type mockProgram struct {
	renderCalls    int
	addBountyCalls int
	updateCalls    int
	removeCalls    int
	outlineCalls   int
	addModCalls    int
	removeModCalls int
	transferCalls  int
	payoutCalls    int
	version        string
}

// UpgradeInfo implements bt.BountyProgram using the mock version.
func (m *mockProgram) UpgradeInfo(cur realm) bt.UpgradeInfo {
	return bt.NewUpgradeInfo(0, cur, m, m.version, m.version)
}

// Render implements bt.BountyProgram with a recorded call count.
func (m *mockProgram) Render(cur realm, path string) string {
	m.renderCalls++
	return "mock-render:" + path
}

// BountyCount implements bt.BountyProgram with a fixed count.
func (m *mockProgram) BountyCount() int64 { return 42 }

// PayoutCount implements bt.BountyProgram with a fixed count.
func (m *mockProgram) PayoutCount() int64 { return 7 }

// ModeratorCount implements bt.BountyProgram with a fixed count.
func (m *mockProgram) ModeratorCount() int64 { return 3 }

// Outline implements bt.BountyProgram with a fixed outline.
func (m *mockProgram) Outline() string { return "mock-outline" }

// Authority implements bt.BountyProgram with a fixed description.
func (m *mockProgram) Authority() string { return "mock-authority" }

// IsModerator implements bt.BountyProgram for a fixed moderator.
func (m *mockProgram) IsModerator(addr address) bool {
	return addr == carolAddr
}

// GetModerators implements bt.BountyProgram with one fixed moderator.
func (m *mockProgram) GetModerators() []address { return []address{carolAddr} }

// GetBounty implements bt.BountyProgram for routing tests.
func (m *mockProgram) GetBounty(id int64) (bt.Bounty, bool) {
	return bt.Bounty{ID: id, Ref: "mock-ref", RecipientName: "alice", RecipientAddr: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 10}}, Status: bt.StatusUnpaid}, true
}

// ListBounties implements bt.BountyProgram with one placeholder bounty.
func (m *mockProgram) ListBounties(offset, count int) []bt.Bounty {
	return []bt.Bounty{{ID: 900}}
}

// GetPayout implements bt.BountyProgram for routing tests.
func (m *mockProgram) GetPayout(id int64) (bt.Payout, bool) {
	return bt.Payout{ID: id, Height: 99}, true
}

// ListPayouts implements bt.BountyProgram with one placeholder payout.
func (m *mockProgram) ListPayouts(offset, count int) []bt.Payout {
	return []bt.Payout{{ID: 700}}
}

// AddBounty implements bt.BountyProgram and records the routed call.
func (m *mockProgram) AddBounty(_ int, rlm realm, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) (int64, error) {
	m.addBountyCalls++
	return 99, nil
}

// UpdateBounty implements bt.BountyProgram and records the routed call.
func (m *mockProgram) UpdateBounty(_ int, rlm realm, id int64, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) error {
	m.updateCalls++
	return nil
}

// RemoveBounty implements bt.BountyProgram and records the routed call.
func (m *mockProgram) RemoveBounty(_ int, rlm realm, id int64) error {
	m.removeCalls++
	return nil
}

// SetOutline implements bt.BountyProgram and records the routed call.
func (m *mockProgram) SetOutline(_ int, rlm realm, outline string) error {
	m.outlineCalls++
	return nil
}

// AddModerator implements bt.BountyProgram and records the routed call.
func (m *mockProgram) AddModerator(_ int, rlm realm, addr address) error {
	m.addModCalls++
	return nil
}

// RemoveModerator implements bt.BountyProgram and records the routed call.
func (m *mockProgram) RemoveModerator(_ int, rlm realm, addr address) error {
	m.removeModCalls++
	return nil
}

// TransferOwnership implements bt.BountyProgram and records the routed call.
func (m *mockProgram) TransferOwnership(_ int, rlm realm, newAuthority authz.Authority) error {
	m.transferCalls++
	return nil
}

// Payout implements bt.BountyProgram and spends from the proxy bank.
func (m *mockProgram) Payout(_ int, rlm realm, records []bt.Record) error {
	banker.NewBanker(banker.BankerTypeRealmSend, rlm).SendCoins(rlm.Address(), records[0].Target, records[0].Amount)
	m.payoutCalls++
	return nil
}

func callSetUpgrade(cur realm, impl bt.BountyProgram, info *bt.UpgradeInfo) error {
	return setUpgrade(0, cur, impl, info)
}

// TestUpgradeRouting exercises upgrade routing, configuration snapshot
// invalidation, ownership synchronization, and rollback from the v1 copy.
func TestUpgradeRouting(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), modAddr)
	fundTestRealm(chain.Coins{{Denom: "ugnot", Amount: 500}})
	testing.SetRealm(testing.NewUserRealm(modAddr))
	id := AddBounty(cross(cur), "ref", "", "", "", "alice", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 10}})

	m := &mockProgram{version: "v1"}
	testing.SetRealm(testing.NewUserRealm(stranger))
	expectPanic(t, cur, "non-owner SetUpgrade", func() {
		SetUpgrade(cross(cur), m)
	})
	if upgraded != nil {
		t.Fatalf("upgrade set by non-owner")
	}

	// Owner sets the interface.
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), ownerAddr)
	SetUpgrade(cross(cur), m)
	if upgraded == nil {
		t.Fatalf("upgrade not set")
	}

	// Views route to mock.
	if BountyCount() != 42 || PayoutCount() != 7 || ModeratorCount() != 3 {
		t.Fatalf("view counts did not route")
	}
	if Outline() != "mock-outline" || Authority() != "mock-authority" {
		t.Fatalf("outline/authority did not route")
	}
	if b, ok := GetBounty(id); !ok || b.Ref != "mock-ref" {
		t.Fatalf("GetBounty did not route: %+v", b)
	}
	if l := ListBounties(0, 10); len(l) != 1 || l[0].ID != 900 {
		t.Fatalf("ListBounties did not route")
	}
	if p, ok := GetPayout(1); !ok || p.Height != 99 {
		t.Fatalf("GetPayout did not route: %+v", p)
	}
	if l := ListPayouts(0, 10); len(l) != 1 || l[0].ID != 700 {
		t.Fatalf("ListPayouts did not route")
	}
	if !IsModerator(carolAddr) || IsModerator(aliceAddr) {
		t.Fatalf("IsModerator did not route")
	}
	if gm := GetModerators(); len(gm) != 1 || gm[0] != carolAddr {
		t.Fatalf("GetModerators did not route")
	}
	if Render(cross(cur), "xyz") != "mock-render:xyz" || m.renderCalls != 1 {
		t.Fatalf("Render did not route")
	}

	// Mutations route through interface.
	gotID := AddBounty(cross(cur), "r", "t", "l", "n", "u", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 1}})
	if gotID != 99 || m.addBountyCalls != 1 {
		t.Fatalf("AddBounty did not route")
	}
	UpdateBounty(cross(cur), gotID, "r", "t", "l", "n", "u", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 1}})
	if m.updateCalls != 1 {
		t.Fatalf("UpdateBounty did not route")
	}
	RemoveBounty(cross(cur), gotID)
	if m.removeCalls != 1 {
		t.Fatalf("RemoveBounty did not route")
	}
	SetOutline(cross(cur), "outline")
	if m.outlineCalls != 1 {
		t.Fatalf("SetOutline did not route")
	}
	AddModerator(cross(cur), aliceAddr)
	if m.addModCalls != 1 {
		t.Fatalf("AddModerator did not route")
	}
	RemoveModerator(cross(cur), aliceAddr)
	if m.removeModCalls != 1 {
		t.Fatalf("RemoveModerator did not route")
	}
	records := []bt.Record{{ID: id, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 10}}}}
	req := NewPayoutProposal(cross(cur), records)
	if !strings.Contains(req.Description(), "10ugnot") {
		t.Fatal("proxy proposal did not describe the active payout")
	}
	Payout(cross(cur), records)
	if m.payoutCalls != 1 {
		t.Fatalf("Payout did not route")
	}

	// Transfer ownership routes to the implementation and updates v1 authority.
	TransferOwnershipToAddress(cross(cur), newOwner)
	if m.transferCalls != 1 {
		t.Fatalf("TransferOwnership did not route")
	}
	testing.SetRealm(testing.NewUserRealm(newOwner))
	// New owner can clear the upgrade; v1 state is back.
	SetUpgrade(cross(cur), nil)
	if upgraded != nil {
		t.Fatalf("upgrade not cleared")
	}
	if BountyCount() != 1 {
		t.Fatalf("v1 state not restored: %d", BountyCount())
	}
	if Outline() != "outline" || PayoutCount() != 1 || nextBountyID != gotID+1 {
		t.Fatal("v1 lost changes made during upgrade")
	}
	if b, ok := GetBounty(id); !ok || b.Status != bt.StatusPaid {
		t.Fatal("clearing an upgrade revived a paid bounty")
	}
	expectPanic(t, cur, "paid before clearing", func() { Payout(cross(cur), records) })
	if m.payoutCalls != 1 {
		t.Fatal("mock called after clearing upgrade")
	}

	// A proposal built for one upgrade configuration must not apply a changed one.
	staleInfo := m.UpgradeInfo(cross(cur))
	m.version = "v2"
	if err := callSetUpgrade(cross(cur), m, &staleInfo); err == nil || !strings.Contains(err.Error(), "configuration changed") {
		t.Fatalf("stale upgrade configuration not rejected: %v", err)
	}
	if upgraded != nil {
		t.Fatal("stale upgrade applied")
	}
}

// TestRenderPaginationAndSanitization exercises pages, filters, detail links,
// and markdown sanitization.
func TestRenderPaginationAndSanitization(cur realm, t *testing.T) {
	resetTestState()
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	AddModerator(cross(cur), modAddr)
	testing.SetRealm(testing.NewUserRealm(modAddr))

	// Add 12 bounties; then a hostile one.
	for i := 1; i <= 12; i++ {
		AddBounty(cross(cur),
			"ref-"+itoa(i),
			"Title "+itoa(i),
			"https://example.com/"+itoa(i),
			"notes "+itoa(i),
			"user"+itoa(i),
			aliceAddr,
			chain.Coins{{Denom: "ugnot", Amount: int64(i)}},
		)
	}
	hostileID := AddBounty(cross(cur),
		"<script>alert(1)</script>",
		"Bad title\n# injected",
		"javascript:alert(1)",
		"notes\n<script>alert(2)</script>",
		"\x60bad_user\x60",
		aliceAddr,
		chain.Coins{{Denom: "ugnot", Amount: 999}},
	)

	home := Render(cross(cur), "")
	if !strings.Contains(home, "About the program") || !strings.Contains(home, "All bounties") {
		t.Fatalf("home missing expected content")
	}
	if strings.Contains(home, "<script>") {
		t.Fatalf("home leaked script tag")
	}

	page1 := Render(cross(cur), "bounties")
	if !strings.Contains(page1, "Page 1 of 2") || !strings.Contains(page1, "Next →") {
		t.Fatalf("page 1 pager missing:\n%s", page1)
	}
	if !strings.Contains(page1, "bounties/13") {
		t.Fatalf("newest bounty not on page 1")
	}
	page2 := Render(cross(cur), "bounties?page=2")
	if !strings.Contains(page2, "Page 2 of 2") || !strings.Contains(page2, "← Previous") {
		t.Fatalf("page 2 pager missing")
	}
	if !strings.Contains(page2, "bounties/2?page=2") || strings.Contains(page2, "bounties/13") {
		t.Fatalf("page 2 contents wrong: %s", page2)
	}
	if !strings.Contains(Render(cross(cur), "bounties?status=unpaid&page=2"), "bounties/2?status=unpaid&page=2") ||
		!strings.Contains(Render(cross(cur), "bounties/2?status=unpaid&page=2"), ":bounties?status=unpaid&page=2") {
		t.Fatal("detail navigation lost page or status")
	}
	clamped := Render(cross(cur), "bounties?page=999")
	if !strings.Contains(clamped, "Page 2 of 2") {
		t.Fatalf("page not clamped to last page")
	}
	detail := Render(cross(cur), "bounties/"+itoa(int(hostileID)))
	if strings.Contains(detail, "\n# injected") || strings.Contains(detail, "\n<script>") || strings.Contains(detail, "javascript:") {
		t.Fatalf("detail leaked hostile content:\n%s", detail)
	}
	if !strings.Contains(detail, "invalid URL omitted") {
		t.Fatalf("invalid link was not omitted")
	}
	if !strings.Contains(Render(cross(cur), "bounties/notanumber"), "Invalid bounty ID") {
		t.Fatalf("invalid bounty id page wrong")
	}
	if !strings.Contains(Render(cross(cur), "bounties/9999"), "Bounty Not Found") {
		t.Fatalf("missing bounty page wrong")
	}
	if !strings.Contains(Render(cross(cur), "payouts"), "No payouts yet") {
		t.Fatalf("empty payouts page wrong")
	}
	if !strings.Contains(Render(cross(cur), "moderators"), modAddr.String()) {
		t.Fatalf("moderators page missing moderator")
	}
	if !strings.Contains(Render(cross(cur), "nope"), "Not Found") {
		t.Fatalf("not found page wrong")
	}

	// Paid filter and payout pages after a payout.
	fundTestRealm(chain.Coins{{Denom: "ugnot", Amount: 10000}})
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	Payout(cross(cur), []bt.Record{{ID: 12, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 12}}}})
	paid := Render(cross(cur), "bounties?status=paid")
	if !strings.Contains(paid, "bounties/12") || strings.Contains(paid, "bounties/11") {
		t.Fatalf("paid filter wrong:\n%s", paid)
	}
	payoutsPage := Render(cross(cur), "payouts")
	if !strings.Contains(payoutsPage, "payouts/1") {
		t.Fatalf("payouts page missing payout")
	}
	payoutDetail := Render(cross(cur), "payouts/1")
	if !strings.Contains(payoutDetail, "bounties/12") || !strings.Contains(payoutDetail, "Block height") {
		t.Fatalf("payout detail wrong:\n%s", payoutDetail)
	}
	// Outline is sanitized as rich markdown.
	testing.SetRealm(testing.NewUserRealm(modAddr))
	SetOutline(cross(cur), "## Policy\n\n<script>alert(3)</script>\n\n- item")
	out := Render(cross(cur), "")
	if strings.Contains(out, "\n<script>") || !strings.Contains(out, "Policy") {
		t.Fatalf("outline sanitization failed:\n%s", out)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var buf [32]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// TestUpgradeCrossRealmFixture exercises upgrade routing across a real foreign
// realm boundary using the testdata fixture.
func TestUpgradeCrossRealmFixture(cur realm, t *testing.T) {
	resetTestState()
	fundTestRealm(chain.Coins{{Denom: "ugnot", Amount: 500}})
	testing.SetRealm(testing.NewUserRealm(ownerAddr))

	AddModerator(cross(cur), ownerAddr)
	AddModerator(cross(cur), stranger)
	first := AddBounty(cross(cur), "", "", "", "", "first", bobAddr, chain.Coins{{Denom: "ugnot", Amount: 1}})
	prog := fixture.New(ownerAddr)
	SetUpgrade(cross(cur), prog)

	if BountyCount() != 5 {
		t.Fatalf("fixture view count wrong: %d", BountyCount())
	}
	if Outline() != "fixture-outline" || Authority() != "fixture-authority" {
		t.Fatalf("fixture outline/authority wrong")
	}
	if b, ok := GetBounty(12); !ok || b.Ref != "fixture-ref" {
		t.Fatalf("fixture GetBounty wrong: %+v", b)
	}
	if l := ListBounties(0, 10); len(l) != 1 || l[0].ID != 77 {
		t.Fatalf("fixture ListBounties wrong")
	}
	if pay, ok := GetPayout(3); !ok || pay.Height != 88 {
		t.Fatalf("fixture GetPayout wrong: %+v", pay)
	}
	if l := ListPayouts(0, 10); len(l) != 1 || l[0].ID != 700 {
		t.Fatalf("fixture ListPayouts wrong")
	}
	if PayoutCount() != 0 || ModeratorCount() != 2 || !IsModerator(ownerAddr) {
		t.Fatalf("fixture scalar views wrong")
	}
	if gm := GetModerators(); len(gm) != 1 || gm[0] != ownerAddr {
		t.Fatalf("fixture moderators wrong")
	}
	if Render(cross(cur), "abc") != "fixture-render:abc" {
		t.Fatalf("fixture Render wrong")
	}

	// Authorized write crosses through the interface with the proxy cur
	// token, so the fixture own owner authority accepts it.
	got := AddBounty(cross(cur), "r", "t", "l", "n", "u", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 25}})
	if got != 600 || prog.AddCalls != 1 || prog.Count != 6 {
		t.Fatalf("fixture AddBounty auth/call failed: got=%d calls=%d count=%d", got, prog.AddCalls, prog.Count)
	}
	UpdateBounty(cross(cur), got, "r", "tt", "l", "n", "u", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 25}})
	if prog.UpdateCalls != 1 {
		t.Fatalf("fixture UpdateBounty not called")
	}
	RemoveBounty(cross(cur), first)
	if prog.RemoveCalls != 1 {
		t.Fatal("fixture RemoveBounty not called")
	}
	SetOutline(cross(cur), "new")
	if prog.OutlineCalls != 1 {
		t.Fatalf("fixture SetOutline not called")
	}
	AddModerator(cross(cur), modAddr)
	if prog.AddModCalls != 1 {
		t.Fatalf("fixture AddModerator not called")
	}
	RemoveModerator(cross(cur), modAddr)
	if prog.RemModCalls != 1 {
		t.Fatalf("fixture RemoveModerator not called")
	}

	// A v1 moderator also has to pass the fixture's own authorization.
	testing.SetRealm(testing.NewUserRealm(stranger))
	expectPanic(t, cur, "cross-realm unauthorized AddBounty", func() {
		AddBounty(cross(cur), "r", "t", "l", "n", "u", aliceAddr, chain.Coins{{Denom: "ugnot", Amount: 1}})
	})
	if prog.AddCalls != 1 {
		t.Fatalf("unauthorized call reached fixture mutation")
	}

	// Payout uses the passed cur token to spend from the v1 proxy bank.
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	Payout(cross(cur), []bt.Record{{ID: got, Target: aliceAddr, Amount: chain.Coins{{Denom: "ugnot", Amount: 25}}}})
	if prog.PayoutCalls != 1 {
		t.Fatalf("fixture Payout not called")
	}
	if got := banker.NewReadonlyBanker().GetCoin(aliceAddr, "ugnot"); got != 25 {
		t.Fatalf("fixture payout did not pay alice: %d", got)
	}
	if got := banker.NewReadonlyBanker().GetCoin(chain.PackageAddress(realmPkgPath), "ugnot"); got != 475 {
		t.Fatalf("fixture payout did not spend proxy bank: %d", got)
	}

	// Ownership transfer updates both the v1 proxy and the fixture.
	TransferOwnershipToAddress(cross(cur), newOwner)
	testing.SetRealm(testing.NewUserRealm(ownerAddr))
	expectPanic(t, cur, "old owner after cross-realm transfer", func() {
		AddModerator(cross(cur), modAddr)
	})
	testing.SetRealm(testing.NewUserRealm(newOwner))
	AddModerator(cross(cur), modAddr)
	if prog.AddModCalls != 2 {
		t.Fatalf("new owner call did not reach fixture")
	}
	SetUpgrade(cross(cur), nil)
	if upgraded != nil || PayoutCount() != 1 || !IsModerator(modAddr) {
		t.Fatalf("clear lost upgraded state")
	}
	b, ok := GetBounty(got)
	if !ok || b.Status != bt.StatusPaid || b.PaidTo != aliceAddr || b.Title != "tt" {
		t.Fatal("missing upgraded bounty after clear")
	}
}
