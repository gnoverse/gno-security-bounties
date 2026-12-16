package security_bounties

import (
	"chain"
	"errors"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/moul/authz/v0"
	"gno.land/p/nt/markdown/sanitize/v0"
	"gno.land/r/gov/dao"
)

func AddModerator(cur realm, addr address) {
	if err := addModeratorDispatch(0, cur, addr); err != nil {
		panic(err.Error())
	}
}

func addModeratorDispatch(_ int, rlm realm, addr address) error {
	if upgraded != nil {
		return upgraded.AddModerator(0, rlm, addr)
	}
	return addModeratorV1(0, rlm, addr)
}

func addModeratorV1(_ int, rlm realm, addr address) error {
	if err := requireLive(0, rlm); err != nil {
		return err
	}
	if !addr.IsValid() {
		return errors.New("invalid moderator address")
	}
	return auth.DoByPrevious(0, rlm, "add_moderator", func() error {
		if moderators.Has(addr) {
			return errors.New("address is already a moderator")
		}
		moderators.Add(addr)
		chain.Emit("ModeratorAdded", "address", addr.String())
		return nil
	})
}

func RemoveModerator(cur realm, addr address) {
	if err := removeModeratorDispatch(0, cur, addr); err != nil {
		panic(err.Error())
	}
}

func removeModeratorDispatch(_ int, rlm realm, addr address) error {
	if upgraded != nil {
		return upgraded.RemoveModerator(0, rlm, addr)
	}
	return removeModeratorV1(0, rlm, addr)
}

func removeModeratorV1(_ int, rlm realm, addr address) error {
	if err := requireLive(0, rlm); err != nil {
		return err
	}
	if !addr.IsValid() {
		return errors.New("invalid moderator address")
	}
	return auth.DoByPrevious(0, rlm, "remove_moderator", func() error {
		if !moderators.Has(addr) {
			return errors.New("address is not a moderator")
		}
		moderators.Remove(addr)
		chain.Emit("ModeratorRemoved", "address", addr.String())
		return nil
	})
}

func NewAddModeratorProposal(cur realm, addr address) dao.ProposalRequest {
	if upgraded != nil {
		return toProposalRequest(upgraded.NewAddModeratorProposal(cross(cur), addr))
	}
	if !addr.IsValid() {
		panic("invalid moderator address")
	}
	cb := func(cur realm) error {
		return addModeratorDispatch(0, cur, addr)
	}
	desc := "This proposal adds " + sanitize.InlineCode(addr.String()) +
		" as a moderator of the security bounty realm (" + realmPkgPath + ")."
	e := dao.NewSimpleExecutor(0, cur, cb, "Add security bounty moderator")
	return dao.NewProposalRequest("Add Security Bounties Moderator", desc, e)
}

func NewRemoveModeratorProposal(cur realm, addr address) dao.ProposalRequest {
	if upgraded != nil {
		return toProposalRequest(upgraded.NewRemoveModeratorProposal(cross(cur), addr))
	}
	if !addr.IsValid() {
		panic("invalid moderator address")
	}
	cb := func(cur realm) error {
		return removeModeratorDispatch(0, cur, addr)
	}
	desc := "This proposal removes " + sanitize.InlineCode(addr.String()) +
		" from the moderators of the security bounty realm (" + realmPkgPath + ")."
	e := dao.NewSimpleExecutor(0, cur, cb, "Remove security bounty moderator")
	return dao.NewProposalRequest("Remove Security Bounties Moderator", desc, e)
}

// TransferOwnership replaces the realm's owner authority.  The caller must be
// the current owner (for GovDAO this is normally executed through a GovDAO
// proposal).  When an upgraded implementation is set, the transfer is also
// applied to it so both layers stay owned by the same authority.
func TransferOwnership(cur realm, newAuthority authz.Authority) {
	if err := transferOwnershipDispatch(0, cur, newAuthority); err != nil {
		panic(err.Error())
	}
}

func TransferOwnershipToRealm(cur realm, newOwnerPath string) {
	newAuthority := authz.NewContractAuthority(newOwnerPath, authPassThrough)
	if err := transferOwnershipDispatch(0, cur, newAuthority); err != nil {
		panic(err.Error())
	}
}

func TransferOwnershipToAddress(cur realm, newOwner address) {
	if !newOwner.IsValid() {
		panic("invalid owner address")
	}
	newAuthority := authz.NewMemberAuthority(newOwner)
	if err := transferOwnershipDispatch(0, cur, newAuthority); err != nil {
		panic(err.Error())
	}
}

func transferOwnershipDispatch(_ int, rlm realm, newAuthority authz.Authority) error {
	if newAuthority == nil {
		return errors.New("new authority cannot be nil")
	}
	if err := requireLive(0, rlm); err != nil {
		return err
	}
	return auth.DoByPrevious(0, rlm, "transfer_ownership", func() error {
		if upgraded != nil {
			if err := upgraded.TransferOwnership(0, rlm, newAuthority); err != nil {
				return err
			}
		}
		if err := auth.Transfer(0, rlm, newAuthority); err != nil {
			// If the upgraded layer already changed its authority, panic so the
			// whole transaction reverts rather than leaving the two out of sync.
			panic(err.Error())
		}
		chain.Emit("OwnershipTransferred",
			"by", rlm.Previous().Address().String(),
		)
		return nil
	})
}

func NewTransferOwnershipToRealmProposal(cur realm, newOwnerPath string) dao.ProposalRequest {
	newAuthority := authz.NewContractAuthority(newOwnerPath, authPassThrough)
	desc := "This proposal transfers ownership of the security bounty realm to the realm " +
		sanitize.InlineCode(newOwnerPath) + "."
	cb := func(cur realm) error {
		return transferOwnershipDispatch(0, cur, newAuthority)
	}
	e := dao.NewSimpleExecutor(0, cur, cb, "Transfer security bounty ownership")
	return dao.NewProposalRequest("Transfer Security Bounties Ownership", desc, e)
}

func NewTransferOwnershipToAddressProposal(cur realm, newOwner address) dao.ProposalRequest {
	if !newOwner.IsValid() {
		panic("invalid owner address")
	}
	newAuthority := authz.NewMemberAuthority(newOwner)
	desc := "This proposal transfers ownership of the security bounty realm to " +
		sanitize.InlineCode(newOwner.String()) + "."
	cb := func(cur realm) error {
		return transferOwnershipDispatch(0, cur, newAuthority)
	}
	e := dao.NewSimpleExecutor(0, cur, cb, "Transfer security bounty ownership")
	return dao.NewProposalRequest("Transfer Security Bounties Ownership", desc, e)
}

// SetUpgrade sets or clears the replacement implementation.  It always remains
// under this realm's own owner authority (like govdao's UpdateImpl), so the
// owner can replace a broken upgrade or roll back to v1 state.
func SetUpgrade(cur realm, impl bt.BountyProgram) {
	if err := requireLive(0, cur); err != nil {
		panic(err.Error())
	}
	if err := auth.DoByPrevious(0, cur, "set_upgrade", func() error {
		upgraded = impl
		if impl == nil {
			chain.Emit("UpgradeCleared", "by", cur.Previous().Address().String())
		} else {
			chain.Emit("UpgradeSet", "by", cur.Previous().Address().String())
		}
		return nil
	}); err != nil {
		panic(err.Error())
	}
}

func NewSetUpgradeProposal(cur realm, impl bt.BountyProgram) dao.ProposalRequest {
	var desc string
	if impl == nil {
		desc = "This proposal clears the replacement implementation of the security bounty realm, returning all requests to the built-in v1 implementation."
	} else {
		desc = "This proposal sets a replacement implementation for the security bounty realm. Once executed, all normal realm requests are routed through the shared BountyProgram interface to the new implementation."
	}
	cb := func(cur realm) error {
		if err := requireLive(0, cur); err != nil {
			return err
		}
		return auth.DoByPrevious(0, cur, "set_upgrade", func() error {
			upgraded = impl
			if impl == nil {
				chain.Emit("UpgradeCleared", "by", cur.Previous().Address().String())
			} else {
				chain.Emit("UpgradeSet", "by", cur.Previous().Address().String())
			}
			return nil
		})
	}
	e := dao.NewSimpleExecutor(0, cur, cb, "Set security bounty upgrade implementation")
	return dao.NewProposalRequest("Upgrade Security Bounties Realm", desc, e)
}

func toProposalRequest(v any) dao.ProposalRequest {
	req, ok := v.(dao.ProposalRequest)
	if !ok {
		panic("upgrade returned an invalid proposal request")
	}
	return req
}
