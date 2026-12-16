package security_bounties

import (
	bt "gno.land/p/gnoland/security_bounties/v1"
)

func BountyCount() int64 {
	if upgraded != nil {
		return upgraded.BountyCount()
	}
	return int64(bounties.Size())
}

func GetBounty(id int64) (bt.Bounty, bool) {
	if upgraded != nil {
		return upgraded.GetBounty(id)
	}
	rec := getBountyRec(id)
	if rec == nil {
		return bt.Bounty{}, false
	}
	return toBounty(rec), true
}

func ListBounties(offset, count int) []bt.Bounty {
	if upgraded != nil {
		return upgraded.ListBounties(offset, count)
	}
	if offset < 0 {
		offset = 0
	}
	if count <= 0 {
		return []bt.Bounty{}
	}
	if count > maxListLimit {
		count = maxListLimit
	}
	total := bounties.Size()
	if offset >= total {
		return []bt.Bounty{}
	}
	if offset+count > total {
		count = total - offset
	}
	out := make([]bt.Bounty, 0, count)
	bounties.IterateByOffset(offset, count, func(_ string, v any) bool {
		rec, _ := v.(*bountyRecord)
		if rec != nil {
			out = append(out, toBounty(rec))
		}
		return false
	})
	return out
}

func PayoutCount() int64 {
	if upgraded != nil {
		return upgraded.PayoutCount()
	}
	return int64(payouts.Size())
}

func GetPayout(id int64) (bt.Payout, bool) {
	if upgraded != nil {
		return upgraded.GetPayout(id)
	}
	rec := getPayoutRec(id)
	if rec == nil {
		return bt.Payout{}, false
	}
	return toPayout(rec), true
}

func ListPayouts(offset, count int) []bt.Payout {
	if upgraded != nil {
		return upgraded.ListPayouts(offset, count)
	}
	if offset < 0 {
		offset = 0
	}
	if count <= 0 {
		return []bt.Payout{}
	}
	if count > maxListLimit {
		count = maxListLimit
	}
	total := payouts.Size()
	if offset >= total {
		return []bt.Payout{}
	}
	if offset+count > total {
		count = total - offset
	}
	out := make([]bt.Payout, 0, count)
	payouts.IterateByOffset(offset, count, func(_ string, v any) bool {
		rec, _ := v.(*payoutRecord)
		if rec != nil {
			out = append(out, toPayout(rec))
		}
		return false
	})
	return out
}

func ModeratorCount() int64 {
	if upgraded != nil {
		return upgraded.ModeratorCount()
	}
	return int64(moderators.Size())
}

func GetModerators() []address {
	if upgraded != nil {
		return upgraded.GetModerators()
	}
	out := make([]address, 0, moderators.Size())
	moderators.IterateByOffset(0, moderators.Size(), func(addr address) bool {
		out = append(out, addr)
		return false
	})
	return out
}

func IsModerator(addr address) bool {
	if upgraded != nil {
		return upgraded.IsModerator(addr)
	}
	return moderators.Has(addr)
}

func Outline() string {
	if upgraded != nil {
		return upgraded.Outline()
	}
	return outline
}

func Authority() string {
	if upgraded != nil {
		return upgraded.Authority()
	}
	return auth.String()
}
