package security_bounties

import (
	"chain"
	"errors"
	"sort"
	"strings"
)

func requireLive(_ int, rlm realm) error {
	if !rlm.IsCurrent() {
		return errNotLive
	}
	return nil
}

func requireModerator(_ int, rlm realm) error {
	if err := requireLive(0, rlm); err != nil {
		return err
	}
	if !moderators.Has(rlm.Previous().Address()) {
		return errors.New("unauthorized: caller is not a moderator")
	}
	return nil
}

func validateOptionalAddress(addr address) error {
	if string(addr) == "" {
		return nil
	}
	if !addr.IsValid() {
		return errors.New("invalid recipient address")
	}
	return nil
}

func validateBountyFields(ref, title, link, notes, recipientName string, recipientAddr address) error {
	if len(ref) > maxRefLen {
		return errors.New("advisory reference is too long")
	}
	if len(title) > maxTitleLen {
		return errors.New("title is too long")
	}
	if len(link) > maxLinkLen {
		return errors.New("link is too long")
	}
	if len(notes) > maxNotesLen {
		return errors.New("notes are too long")
	}
	if strings.TrimSpace(recipientName) == "" {
		return errors.New("recipient name cannot be empty")
	}
	if len(recipientName) > maxRecipientNameLen {
		return errors.New("recipient name is too long")
	}
	return validateOptionalAddress(recipientAddr)
}

func validateDenom(denom string) error {
	if len(denom) < 3 || len(denom) > maxDenomLen {
		return errors.New("invalid coin denom length")
	}
	c0 := denom[0]
	if (c0 < 'a' || c0 > 'z') && c0 != '/' {
		return errors.New("invalid coin denom")
	}
	for i := 1; i < len(denom); i++ {
		c := denom[i]
		switch {
		case c >= 'a' && c <= 'z',
			c >= '0' && c <= '9',
			c == '_', c == '.', c == ':', c == '/', c == '-':
		default:
			return errors.New("invalid coin denom")
		}
	}
	return nil
}

// copyValidatedCoins validates a coin set, rejects duplicates and non-positive
// amounts, and returns a fresh copy sorted by denom.
func copyValidatedCoins(amount chain.Coins) (chain.Coins, error) {
	if len(amount) == 0 {
		return nil, errors.New("amount must contain at least one coin")
	}
	if len(amount) > maxCoinsPerAmount {
		return nil, errors.New("amount contains too many coins")
	}
	seen := make(map[string]bool, len(amount))
	out := make(chain.Coins, len(amount))
	for i, c := range amount {
		if err := validateDenom(c.Denom); err != nil {
			return nil, err
		}
		if c.Amount <= 0 {
			return nil, errors.New("coin amount must be positive")
		}
		if seen[c.Denom] {
			return nil, errors.New("duplicate coin denom: " + c.Denom)
		}
		seen[c.Denom] = true
		out[i] = chain.Coin{Denom: c.Denom, Amount: c.Amount}
	}
	sortCoins(out)
	return out, nil
}

func sortCoins(coins chain.Coins) {
	for i := 1; i < len(coins); i++ {
		j := i
		for j > 0 && coins[j].Denom < coins[j-1].Denom {
			coins[j], coins[j-1] = coins[j-1], coins[j]
			j--
		}
	}
}

func coinsEqual(a, b chain.Coins) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Denom != b[i].Denom || a[i].Amount != b[i].Amount {
			return false
		}
	}
	return true
}

// addToTotal accumulates a coin amount in totals, rejecting int64 overflow.
func addToTotal(totals map[string]int64, c chain.Coin) error {
	cur := totals[c.Denom]
	if cur > maxInt64-c.Amount {
		return errors.New("coin total overflow")
	}
	totals[c.Denom] = cur + c.Amount
	return nil
}

func totalsString(totals map[string]int64) string {
	if len(totals) == 0 {
		return "none"
	}
	denoms := make([]string, 0, len(totals))
	for d := range totals {
		denoms = append(denoms, d)
	}
	sort.Strings(denoms)
	parts := make([]string, len(denoms))
	for i, d := range denoms {
		parts[i] = chain.Coin{Denom: d, Amount: totals[d]}.String()
	}
	return strings.Join(parts, ", ")
}
