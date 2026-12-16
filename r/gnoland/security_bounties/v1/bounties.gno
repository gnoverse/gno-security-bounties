package security_bounties

import (
	"chain"
	"errors"
	"strconv"
)

func AddBounty(cur realm, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) int64 {
	if upgraded != nil {
		id, err := upgraded.AddBounty(0, cur, ref, title, link, notes, recipientName, recipientAddr, amount)
		if err != nil {
			panic(err.Error())
		}
		return id
	}
	id, err := addBountyV1(0, cur, ref, title, link, notes, recipientName, recipientAddr, amount)
	if err != nil {
		panic(err.Error())
	}
	return id
}

func addBountyV1(_ int, rlm realm, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) (int64, error) {
	if err := requireModerator(0, rlm); err != nil {
		return 0, err
	}
	if err := validateBountyFields(ref, title, link, notes, recipientName, recipientAddr); err != nil {
		return 0, err
	}
	coins, err := copyValidatedCoins(amount)
	if err != nil {
		return 0, err
	}
	id := nextBountyID
	nextBountyID++
	rec := &bountyRecord{
		id:            id,
		ref:           ref,
		title:         title,
		link:          link,
		notes:         notes,
		recipientName: recipientName,
		recipientAddr: recipientAddr,
		amount:        coins,
	}
	bounties.Set(idKey(id), rec)
	chain.Emit("BountyAdded",
		"id", strconv.FormatInt(id, 10),
		"recipient", recipientAddr.String(),
		"amount", coins.String(),
	)
	return id, nil
}

func UpdateBounty(cur realm, id int64, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) {
	if upgraded != nil {
		if err := upgraded.UpdateBounty(0, cur, id, ref, title, link, notes, recipientName, recipientAddr, amount); err != nil {
			panic(err.Error())
		}
		return
	}
	if err := updateBountyV1(0, cur, id, ref, title, link, notes, recipientName, recipientAddr, amount); err != nil {
		panic(err.Error())
	}
}

func updateBountyV1(_ int, rlm realm, id int64, ref, title, link, notes, recipientName string, recipientAddr address, amount chain.Coins) error {
	if err := requireModerator(0, rlm); err != nil {
		return err
	}
	if err := validateBountyFields(ref, title, link, notes, recipientName, recipientAddr); err != nil {
		return err
	}
	coins, err := copyValidatedCoins(amount)
	if err != nil {
		return err
	}
	rec := getBountyRec(id)
	if rec == nil {
		return errors.New("bounty not found")
	}
	if rec.paid {
		return errors.New("paid bounties are immutable")
	}
	rec.ref = ref
	rec.title = title
	rec.link = link
	rec.notes = notes
	rec.recipientName = recipientName
	rec.recipientAddr = recipientAddr
	rec.amount = coins
	bounties.Set(idKey(rec.id), rec)
	chain.Emit("BountyUpdated",
		"id", strconv.FormatInt(rec.id, 10),
		"recipient", rec.recipientAddr.String(),
		"amount", rec.amount.String(),
	)
	return nil
}

func RemoveBounty(cur realm, id int64) {
	if upgraded != nil {
		if err := upgraded.RemoveBounty(0, cur, id); err != nil {
			panic(err.Error())
		}
		return
	}
	if err := removeBountyV1(0, cur, id); err != nil {
		panic(err.Error())
	}
}

func removeBountyV1(_ int, rlm realm, id int64) error {
	if err := requireModerator(0, rlm); err != nil {
		return err
	}
	rec := getBountyRec(id)
	if rec == nil {
		return errors.New("bounty not found")
	}
	if rec.paid {
		return errors.New("paid bounties are immutable")
	}
	bounties.Remove(idKey(rec.id))
	chain.Emit("BountyRemoved", "id", strconv.FormatInt(rec.id, 10))
	return nil
}

func SetOutline(cur realm, newOutline string) {
	if upgraded != nil {
		if err := upgraded.SetOutline(0, cur, newOutline); err != nil {
			panic(err.Error())
		}
		return
	}
	if err := setOutlineV1(0, cur, newOutline); err != nil {
		panic(err.Error())
	}
}

func setOutlineV1(_ int, rlm realm, newOutline string) error {
	if err := requireModerator(0, rlm); err != nil {
		return err
	}
	if len(newOutline) > maxOutlineLen {
		return errors.New("outline is too long")
	}
	outline = newOutline
	chain.Emit("OutlineUpdated", "length", strconv.Itoa(len(newOutline)))
	return nil
}
