package security_bounties

import (
	"strconv"
	"strings"

	"gno.land/p/moul/md/v0"
	"gno.land/p/moul/realmpath/v0"
	"gno.land/p/nt/markdown/sanitize/v0"
)

func Render(cur realm, path string) string {
	if upgraded != nil {
		return upgraded.Render(cross(cur), path)
	}
	return renderV1(path)
}

func renderV1(path string) string {
	req := realmpath.Parse(path)
	raw := strings.Trim(req.Path, "/")
	switch {
	case raw == "":
		return renderHome()
	case raw == "bounties":
		return renderBounties(req)
	case strings.HasPrefix(raw, "bounties/"):
		return renderBountyDetail(strings.TrimPrefix(raw, "bounties/"))
	case raw == "payouts":
		return renderPayouts(req)
	case strings.HasPrefix(raw, "payouts/"):
		return renderPayoutDetail(strings.TrimPrefix(raw, "payouts/"))
	case raw == "moderators":
		return renderModerators()
	default:
		return renderNotFound()
	}
}

func parsePage(req *realmpath.Request) int {
	ps := req.Query.Get("page")
	if ps == "" {
		return 1
	}
	n, err := strconv.Atoi(ps)
	if err != nil || n < 1 {
		return 1
	}
	return n
}

func realmPageURL(path string, status string, page int) string {
	u := realmURLPath
	if path != "" {
		u += ":" + path
	}
	q := ""
	if status == "paid" || status == "unpaid" {
		q = "status=" + status
	}
	if page > 1 {
		if q != "" {
			q += "&"
		}
		q += "page=" + strconv.Itoa(page)
	}
	if q != "" {
		u += "?" + q
	}
	return u
}

func bountyURL(id int64) string {
	return realmURLPath + ":bounties/" + strconv.FormatInt(id, 10)
}

func payoutURL(id int64) string {
	return realmURLPath + ":payouts/" + strconv.FormatInt(id, 10)
}

func renderPager(basePath string, status string, page int, totalPages int) string {
	if totalPages <= 1 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\nPage ")
	b.WriteString(strconv.Itoa(page))
	b.WriteString(" of ")
	b.WriteString(strconv.Itoa(totalPages))
	if page > 1 {
		b.WriteString(" · ")
		b.WriteString(md.Link("← Previous", realmPageURL(basePath, status, page-1)))
	}
	if page < totalPages {
		b.WriteString(" · ")
		b.WriteString(md.Link("Next →", realmPageURL(basePath, status, page+1)))
	}
	b.WriteString("\n")
	return b.String()
}

func renderHome() string {
	var b strings.Builder
	b.WriteString(md.H1("Gno Security Bounties"))

	out := sanitize.BlockRich(Outline())
	if out == "" {
		b.WriteString("_No program outline has been set._\n\n")
	} else {
		b.WriteString(out)
	}

	var total, unpaid, paid int64
	unpaidTotals := make(map[string]int64)
	paidTotals := make(map[string]int64)
	for i := 0; i < bounties.Size(); i++ {
		_, v := bounties.GetByIndex(i)
		rec, _ := v.(*bountyRecord)
		if rec == nil {
			continue
		}
		total++
		var totals map[string]int64
		if rec.paid {
			paid++
			totals = paidTotals
		} else {
			unpaid++
			totals = unpaidTotals
		}
		for _, c := range rec.amount {
			_ = addToTotal(totals, c)
		}
	}

	b.WriteString("## Summary\n\n")
	b.WriteString("- **Bounties:** " + strconv.FormatInt(total, 10) +
		" total (" + strconv.FormatInt(unpaid, 10) + " unpaid, " +
		strconv.FormatInt(paid, 10) + " paid)\n")
	b.WriteString("- **Unpaid total:** " + sanitize.InlineCode(totalsString(unpaidTotals)) + "\n")
	b.WriteString("- **Paid total:** " + sanitize.InlineCode(totalsString(paidTotals)) + "\n")
	b.WriteString("- **Payout batches:** " + strconv.FormatInt(PayoutCount(), 10) + "\n")
	b.WriteString("- **Moderators:** " + strconv.FormatInt(ModeratorCount(), 10) + "\n")

	b.WriteString("\n## Browse\n\n")
	b.WriteString("- " + md.Link("All bounties", realmPageURL("bounties", "", 1)) + "\n")
	b.WriteString("- " + md.Link("Unpaid bounties", realmPageURL("bounties", "unpaid", 1)) + "\n")
	b.WriteString("- " + md.Link("Paid bounties", realmPageURL("bounties", "paid", 1)) + "\n")
	b.WriteString("- " + md.Link("Payout history", realmPageURL("payouts", "", 1)) + "\n")
	b.WriteString("- " + md.Link("Moderators", realmPageURL("moderators", "", 1)) + "\n")
	return b.String()
}

func renderBounties(req *realmpath.Request) string {
	status := req.Query.Get("status")
	if status != "paid" && status != "unpaid" {
		status = ""
	}

	ids := make([]int64, 0)
	for i := bounties.Size() - 1; i >= 0; i-- {
		_, v := bounties.GetByIndex(i)
		rec, _ := v.(*bountyRecord)
		if rec == nil {
			continue
		}
		if status == "paid" && !rec.paid {
			continue
		}
		if status == "unpaid" && rec.paid {
			continue
		}
		ids = append(ids, rec.id)
	}

	total := len(ids)
	totalPages := 0
	if total > 0 {
		totalPages = (total + defaultPageSize - 1) / defaultPageSize
	}
	page := parsePage(req)
	if totalPages > 0 && page > totalPages {
		page = totalPages
	}
	start := (page - 1) * defaultPageSize
	if start > total {
		start = total
	}
	end := start + defaultPageSize
	if end > total {
		end = total
	}

	var b strings.Builder
	b.WriteString(md.H2("Security Bounties"))
	b.WriteString("\n\nFilter: ")
	if status == "" {
		b.WriteString("**All**")
	} else {
		b.WriteString(md.Link("All", realmPageURL("bounties", "", 1)))
	}
	b.WriteString(" · ")
	if status == "unpaid" {
		b.WriteString("**Unpaid**")
	} else {
		b.WriteString(md.Link("Unpaid", realmPageURL("bounties", "unpaid", 1)))
	}
	b.WriteString(" · ")
	if status == "paid" {
		b.WriteString("**Paid**")
	} else {
		b.WriteString(md.Link("Paid", realmPageURL("bounties", "paid", 1)))
	}
	b.WriteString("\n\n")

	if total == 0 {
		b.WriteString("No bounties found.\n")
	} else {
		for i := start; i < end; i++ {
			rec := getBountyRec(ids[i])
			if rec == nil {
				continue
			}
			renderBountyListItem(&b, rec)
		}
		b.WriteString(renderPager("bounties", status, page, totalPages))
	}
	b.WriteString("\n" + md.Link("← Back to overview", realmURLPath) + "\n")
	return b.String()
}

func renderBountyListItem(b *strings.Builder, rec *bountyRecord) {
	title := "Bounty #" + strconv.FormatInt(rec.id, 10)
	if rec.title != "" {
		title += " — " + rec.title
	}
	b.WriteString("### " + md.Link(title, bountyURL(rec.id)) + "\n\n")
	b.WriteString("Status: **" + statusLabel(rec) + "**")
	if rec.ref != "" {
		b.WriteString(" · Ref: " + sanitize.InlineText(rec.ref))
	}
	b.WriteString("\n")
	b.WriteString("Recipient: " + sanitize.InlineText(rec.recipientName))
	if rec.recipientAddr.IsValid() {
		b.WriteString(" (" + sanitize.InlineCode(rec.recipientAddr.String()) + ")")
	} else {
		b.WriteString(" (payout address not set)")
	}
	b.WriteString(" · Amount: " + sanitize.InlineCode(rec.amount.String()))
	if rec.paid {
		b.WriteString(" · Paid in ")
		b.WriteString(md.Link("Payout #"+strconv.FormatInt(rec.payoutID, 10), payoutURL(rec.payoutID)))
		b.WriteString(" at height " + strconv.FormatInt(rec.paidAt, 10))
	}
	b.WriteString("\n\n---\n\n")
}

func statusLabel(rec *bountyRecord) string {
	if rec.paid {
		return "Paid"
	}
	return "Unpaid"
}

func renderBountyDetail(idStr string) string {
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		return "# Invalid bounty ID\n\n" + md.Link("← Back to bounties", realmPageURL("bounties", "", 1)) + "\n"
	}
	rec := getBountyRec(id)
	if rec == nil {
		return "# Bounty Not Found\n\nNo bounty with ID " + strconv.FormatInt(id, 10) +
			" exists.\n\n" + md.Link("← Back to bounties", realmPageURL("bounties", "", 1)) + "\n"
	}

	var b strings.Builder
	b.WriteString(md.H1("Bounty #" + strconv.FormatInt(rec.id, 10)))
	if rec.title != "" {
		b.WriteString("\n" + sanitize.InlineText(rec.title) + "\n")
	}
	b.WriteString("\n## Payment Status\n\n")
	if rec.paid {
		b.WriteString("**Paid.** Paid in ")
		b.WriteString(md.Link("Payout #"+strconv.FormatInt(rec.payoutID, 10), payoutURL(rec.payoutID)))
		b.WriteString(" at block height " + strconv.FormatInt(rec.paidAt, 10) + " to " +
			sanitize.InlineCode(rec.paidTo.String()) + ".\n\n")
	} else {
		b.WriteString("**Unpaid.** This bounty has not been paid yet.\n\n")
	}
	b.WriteString("## Details\n\n")
	if rec.ref != "" {
		b.WriteString("- **Advisory reference:** " + sanitize.InlineText(rec.ref) + "\n")
	}
	if rec.link != "" {
		safe := sanitize.URL(rec.link)
		if safe != "" {
			b.WriteString("- **Link:** " + md.Link("Report / advisory details", safe) + "\n")
		} else {
			b.WriteString("- **Link:** _invalid URL omitted_\n")
		}
	}
	b.WriteString("- **Recipient:** " + sanitize.InlineText(rec.recipientName) + "\n")
	if rec.recipientAddr.IsValid() {
		b.WriteString("- **Payout address:** " + sanitize.InlineCode(rec.recipientAddr.String()) + "\n")
	} else {
		b.WriteString("- **Payout address:** _not set yet_\n")
	}
	b.WriteString("- **Amount:** " + sanitize.InlineCode(rec.amount.String()) + "\n")
	b.WriteString("- **Bounty ID:** " + strconv.FormatInt(rec.id, 10) + "\n")
	if rec.notes != "" {
		b.WriteString("\n## Notes\n\n")
		b.WriteString(sanitize.Block(rec.notes))
	}
	b.WriteString("\n" + md.Link("← Back to bounties", realmPageURL("bounties", "", 1)) + "\n")
	return b.String()
}

func renderPayouts(req *realmpath.Request) string {
	total := payouts.Size()
	totalPages := 0
	if total > 0 {
		totalPages = (total + defaultPageSize - 1) / defaultPageSize
	}
	page := parsePage(req)
	if totalPages > 0 && page > totalPages {
		page = totalPages
	}
	start := (page - 1) * defaultPageSize
	if start > total {
		start = total
	}
	end := start + defaultPageSize
	if end > total {
		end = total
	}

	var b strings.Builder
	b.WriteString(md.H2("Payout History") + "\n\n")
	if total == 0 {
		b.WriteString("No payouts yet.\n")
	} else {
		for offset := start; offset < end; offset++ {
			idx := total - 1 - offset
			_, v := payouts.GetByIndex(idx)
			rec, _ := v.(*payoutRecord)
			if rec == nil {
				continue
			}
			totals := make(map[string]int64)
			for _, r := range rec.records {
				for _, c := range r.Amount {
					_ = addToTotal(totals, c)
				}
			}
			b.WriteString("### " + md.Link("Payout #"+strconv.FormatInt(rec.id, 10), payoutURL(rec.id)) + "\n\n")
			b.WriteString("Height: " + strconv.FormatInt(rec.height, 10) +
				" · Bounties paid: " + strconv.Itoa(len(rec.records)) +
				" · Total: " + sanitize.InlineCode(totalsString(totals)) + "\n\n---\n\n")
		}
		b.WriteString(renderPager("payouts", "", page, totalPages))
	}
	b.WriteString("\n" + md.Link("← Back to overview", realmURLPath) + "\n")
	return b.String()
}

func renderPayoutDetail(idStr string) string {
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		return "# Invalid payout ID\n\n" + md.Link("← Back to payouts", realmPageURL("payouts", "", 1)) + "\n"
	}
	rec := getPayoutRec(id)
	if rec == nil {
		return "# Payout Not Found\n\nNo payout with ID " + strconv.FormatInt(id, 10) +
			" exists.\n\n" + md.Link("← Back to payouts", realmPageURL("payouts", "", 1)) + "\n"
	}
	var b strings.Builder
	b.WriteString(md.H1("Payout #" + strconv.FormatInt(rec.id, 10) + "\n\n"))
	b.WriteString("Block height: " + strconv.FormatInt(rec.height, 10) + "\n\n")
	b.WriteString("## Bounties Paid\n\n")
	for _, r := range rec.records {
		b.WriteString("- " + md.Link("Bounty #"+strconv.FormatInt(r.ID, 10), bountyURL(r.ID)) +
			": " + sanitize.InlineCode(r.Amount.String()) +
			" to " + sanitize.InlineCode(r.Target.String()) + "\n")
	}
	b.WriteString("\n" + md.Link("← Back to payouts", realmPageURL("payouts", "", 1)) + "\n")
	return b.String()
}

func renderModerators() string {
	var b strings.Builder
	b.WriteString(md.H1("Moderators") + "\n\n")
	b.WriteString("Owner authority: " + sanitize.InlineCode(Authority()) + "\n\n")
	mods := GetModerators()
	if len(mods) == 0 {
		b.WriteString("No moderators configured.\n")
	} else {
		for _, addr := range mods {
			b.WriteString("- " + sanitize.InlineCode(addr.String()) + "\n")
		}
	}
	b.WriteString("\nModerators can add, edit, and remove unpaid bounties, set recipient addresses, and edit the program outline. The owner modifies moderators and approves payouts.\n")
	b.WriteString("\n" + md.Link("← Back to overview", realmURLPath) + "\n")
	return b.String()
}

func renderNotFound() string {
	return "# Not Found\n\nThe requested page does not exist.\n\n" + md.Link("← Back to overview", realmURLPath) + "\n"
}
