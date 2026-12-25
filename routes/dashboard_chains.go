package routes

import (
	"time"

	"github.com/signbyte/signbyte-bff/clients"

	"azugo.io/azugo"
	"go.uber.org/zap"
)

const (
	// chainsFirstPage is how many documents the dashboard lists.
	chainsFirstPage = 100
	// chainsPage is the page size of the further reads, the most the document
	// service gives at once.
	chainsPage = 1000
	// maxChainPages bounds the further reads of one dashboard read.
	maxChainPages = 10
)

// wholeListing extends the first page of the chain listing until it holds a
// document of every finished workflow, or ends. The second result is false when
// neither was reached (a page failed, or the bound was met): a document not in
// the listing may then still exist.
func (r *router) wholeListing(ctx *azugo.Context, obo clients.OnBehalf, envs []clients.Summary, first []clients.ChainRow) ([]clients.ChainRow, bool) {
	all := first
	if len(first) < chainsFirstPage {
		return all, true
	}

	listed := chainIDs(first)

	var missing [][]string
	for _, e := range envs {
		if terminalEnvelope[e.Status] && len(e.DocIDs) > 0 && !anyListed(e.DocIDs, listed) {
			missing = append(missing, e.DocIDs)
		}
	}

	last := first[len(first)-1]
	for range maxChainPages {
		if len(missing) == 0 {
			return all, true
		}

		// The listing's cursor: the last action on the last row, and its chain.
		after := last.UpdatedAt.Format(time.RFC3339Nano) + "|" + last.ChainRootID

		page, err := r.Documents().ListChains(ctx, obo, chainsPage, after)
		if err != nil {
			ctx.Log().Warn("document listing read in part", zap.Error(err))

			return all, false
		}

		all = append(all, page.Chains...)
		if len(page.Chains) < chainsPage {
			return all, true
		}
		last = page.Chains[len(page.Chains)-1]

		found := chainIDs(page.Chains)

		rest := missing[:0]
		for _, docs := range missing {
			if !anyListed(docs, found) {
				rest = append(rest, docs)
			}
		}
		missing = rest
	}

	return all, len(missing) == 0
}
