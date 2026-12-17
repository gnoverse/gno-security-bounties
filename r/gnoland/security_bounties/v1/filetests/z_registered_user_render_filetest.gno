// PKGPATH: gno.land/r/gnoland/security_bounties/v1/filetests/z_registered_user_render_filetest
package z_registered_user_render_filetest

import (
	"chain"
	"strings"
	"testing"

	bt "gno.land/p/gnoland/security_bounties/v1"
	"gno.land/p/nt/testutils/v0"
	bounties "gno.land/r/gnoland/security_bounties/v1"
	"gno.land/r/gov/dao"
	daoinit "gno.land/r/gov/dao/init/v0"
	"gno.land/r/sys/users"
)

// Shared test addresses for governance, moderation, and recipients.
var (
	// voter is the GovDAO voter test address.
	voter = testutils.TestAddress("voter")
	// mod is the bounty moderator test address.
	mod = testutils.TestAddress("moderator")
	// alice is the registered recipient test address.
	alice = testutils.TestAddress("alice")
	// bob is the unregistered fallback recipient test address.
	bob = testutils.TestAddress("bob")
)

func init(cur realm) {
	daoinit.InitWithUsers(cross(cur), voter)
	testing.IssueCoins(chain.PackageAddress("gno.land/r/gnoland/security_bounties/v1"), chain.Coins{{Denom: "ugnot", Amount: 1000}})
	// Use the dev-whitelisted r/sys/users init controller to seed a registered profile.
	testing.SetRealm(testing.NewCodeRealm("gno.land/r/sys/users/init"))
	if err := users.RegisterUser(cross(cur), "aeddi", alice); err != nil {
		panic(err)
	}
	if err := users.RegisterUser(cross(cur), "bounty-mod", mod); err != nil {
		panic(err)
	}
}

func approve(cur realm, req dao.ProposalRequest) bool {
	testing.SetOriginCaller(voter)
	testing.SetRealm(testing.NewUserRealm(voter))
	pid := dao.MustCreateProposal(cross(cur), req)
	dao.MustVoteOnProposal(cross(cur), dao.NewVoteRequest(dao.YesVote, pid))
	return dao.ExecuteOrRejectProposal(cross(cur), pid)
}

func main(cur realm) {
	if !approve(cur, bounties.NewAddModeratorProposal(cross(cur), mod)) {
		panic("moderator setup failed")
	}
	testing.SetOriginCaller(mod)
	testing.SetRealm(testing.NewUserRealm(mod))
	coins := chain.Coins{{Denom: "ugnot", Amount: 15}}
	// Stored recipient name differs from the registered username; the
	// registered name should be rendered as a link.
	id := bounties.AddBounty(cross(cur), "REF-REG", "Registered recipient", "", "", "alice-typed", alice, coins)
	// An unregistered address keeps the stored name.
	fallback := bounties.AddBounty(cross(cur), "REF-PLAIN", "Unregistered recipient", "", "", "plainname", bob, coins)
	// With no address, a stored registered username resolves by name too.
	byName := bounties.AddBounty(cross(cur), "REF-NAME", "Registered by name", "", "", "aeddi", address(""), coins)

	list := bounties.Render(cross(cur), "bounties")
	detail := bounties.Render(cross(cur), "bounties/"+itoa(id))
	fallbackDetail := bounties.Render(cross(cur), "bounties/"+itoa(fallback))
	byNameDetail := bounties.Render(cross(cur), "bounties/"+itoa(byName))
	println("list uses registered link:", strings.Contains(list, "Recipient: [@aeddi](/u/aeddi)"))
	println("detail uses registered link:", strings.Contains(detail, "**Recipient:** [@aeddi](/u/aeddi)"))
	println("fallback uses stored name:", strings.Contains(fallbackDetail, "**Recipient:** plainname"))
	println("name resolution without address:", strings.Contains(byNameDetail, "**Recipient:** [@aeddi](/u/aeddi)"))

	testing.SetOriginCaller(voter)
	testing.SetRealm(testing.NewUserRealm(voter))
	req := bounties.NewPayoutProposal(cross(cur), []bt.Record{{ID: id, Target: alice, Amount: coins}})
	println("proposal uses registered link:", strings.Contains(req.Description(), "[@aeddi](/u/aeddi)"))
	modPage := bounties.Render(cross(cur), "moderators")
	println("moderator page uses user link:", strings.Contains(modPage, "- [@bounty-mod](/u/bounty-mod) (\x60"+mod.String()+"\x60)"))
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// Output:
// list uses registered link: true
// detail uses registered link: true
// fallback uses stored name: true
// name resolution without address: true
// proposal uses registered link: true
// moderator page uses user link: true
