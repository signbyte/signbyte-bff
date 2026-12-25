package routes

import (
	"time"

	"github.com/signbyte/signbyte-bff/clients"

	"azugo.io/azugo"
	"go.uber.org/zap"
)

// maxDocumentQuestions bounds how many documents one dashboard read asks the
// document service about, one after another, to learn whether their bytes are
// deleted. A row past the bound is left unmarked.
const maxDocumentQuestions = 20

// terminalEnvelope holds the envelope states nothing further can happen in.
var terminalEnvelope = map[string]bool{"completed": true, "declined": true, "cancelled": true, "expired": true}

// dashboardResponse is the composed dashboard read: everything the library
// view renders, in one fetch, with the row model already enforced server-side —
// ONE ROW PER DOCUMENT CHAIN. A chain covered by an envelope is represented by
// that envelope and subtracted from the standalone list, so the browser can
// never render a document next to the envelope that contains it; and where
// several envelopes cover the same document, only one survives (see
// latestPerChain), so signing a document repeatedly does not multiply its rows.
type dashboardResponse struct {
	// Tasks are the envelopes awaiting the user's signature as an invited signer.
	Tasks []clients.SigningTask `json:"tasks"`
	// Envelopes are the user's own envelopes (each carries its progress
	// projection and attached document ids), collapsed to the one that last
	// acted on each document.
	Envelopes []clients.Summary `json:"envelopes"`
	// Chains are the user's standalone document chains, each collapsed to its
	// single live head (the signed artifact where one exists, else the source).
	Chains []clients.ChainRow `json:"chains"`
}

// dashboard returns the composed library view: the signer inbox, the user's
// envelopes, and their standalone document chains. The chain rows come from the
// document service's chains view (one live head per chain), any chain an
// envelope covers is dropped in favor of that envelope's row, and the envelope
// rows are reduced to one per document.
//
// @operationId PortalDashboard
// @title Composed dashboard rows
// @route /api/portal/v1/dashboard [get].
func (r *router) dashboard(ctx *azugo.Context) {
	if !r.documentsReady(ctx) || !r.envelopeReady(ctx) {
		return
	}
	obo, ok := r.onBehalf(ctx)
	if !ok {
		return
	}

	tasks, err := r.Envelope().SigningTasks(ctx, obo, 0, "")
	if err != nil {
		r.relayErr(ctx, err)

		return
	}
	envs, err := r.Envelope().List(ctx, obo, 0, "")
	if err != nil {
		r.relayErr(ctx, err)

		return
	}
	chains, err := r.Documents().ListChains(ctx, obo, chainsFirstPage, "")
	if err != nil {
		r.relayErr(ctx, err)

		return
	}
	// The rows are those of the first page; what is said about a workflow's
	// documents needs the listing as far as it holds them.
	known, whole := r.wholeListing(ctx, obo, envs.Envelopes, chains.Chains)
	shown := envs.Envelopes
	if whole {
		shown = withoutDestroyedChains(shown, known)
	}

	// Subtract envelope-covered chains: an attached document id is the chain's
	// root (documents are attached before any signing derives from them), but
	// match the head id too so a chain never double-renders.
	covered := map[string]bool{}
	for _, e := range envs.Envelopes {
		for _, id := range e.DocIDs {
			covered[id] = true
		}
	}
	// ...and the invited-signer envelopes too: a signing task covers the owner's
	// shared chain (readable by the invitee via the access grant made at send),
	// which must not render as the viewer's own standalone document while the
	// invitation is open.
	for _, tk := range tasks.Tasks {
		for _, id := range tk.Envelope.DocIDs {
			covered[id] = true
		}
	}
	standalone := make([]clients.ChainRow, 0, len(chains.Chains))
	for _, c := range chains.Chains {
		if covered[c.ChainRootID] || covered[c.ID] {
			continue
		}
		standalone = append(standalone, c)
	}

	out := dashboardResponse{
		Tasks:     tasks.Tasks,
		Envelopes: withRetention(latestPerChain(shown), known),
		Chains:    standalone,
	}
	if out.Tasks == nil {
		out.Tasks = []clients.SigningTask{}
	}
	if out.Envelopes == nil {
		out.Envelopes = []clients.Summary{}
	}

	// The rows the person is asked to act on come first, so the bound on the
	// questions is spent on them.
	rows := make([]*clients.Summary, 0, len(out.Tasks)+len(out.Envelopes))
	for i := range out.Tasks {
		rows = append(rows, &out.Tasks[i].Envelope)
	}
	for i := range out.Envelopes {
		rows = append(rows, &out.Envelopes[i])
	}
	r.markFilesDeleted(ctx, obo, rows, known)

	ctx.JSON(&out)
}

// markFilesDeleted sets FilesDeleted on every open envelope row whose documents'
// bytes are all deleted. A document missing from the chain listing only makes its
// row a candidate: the listing is paged, so the document service is asked about
// each such document, and only its own answer marks the row.
func (r *router) markFilesDeleted(ctx *azugo.Context, obo clients.OnBehalf, rows []*clients.Summary, chains []clients.ChainRow) {
	listed := chainIDs(chains)
	deleted := map[string]bool{} // the answers of this read, by document id

	for _, e := range rows {
		if terminalEnvelope[e.Status] || len(e.DocIDs) == 0 || anyListed(e.DocIDs, listed) {
			continue
		}

		all := true
		for _, doc := range e.DocIDs {
			gone, asked := deleted[doc]
			if !asked && len(deleted) < maxDocumentQuestions {
				gone = r.bytesDeleted(ctx, obo, doc)
				deleted[doc] = gone
			}
			if !gone {
				all = false

				break
			}
		}
		e.FilesDeleted = all
	}
}

// bytesDeleted asks the document service whether a document's bytes are deleted.
// The question is about the chain's live head, not the row the envelope names:
// an uploaded source can be deleted while the signed file made from it is still
// there. Only a head the service reports as expired is a yes. No answer, a server
// error, or "not found" (which the service also answers to a caller without
// access, while the bytes are kept for others) says nothing about the bytes.
func (r *router) bytesDeleted(ctx *azugo.Context, obo clients.OnBehalf, id string) bool {
	chain, err := r.Documents().GetChain(ctx, obo, id)
	if err != nil {
		ctx.Log().Debug("document state unavailable", zap.Error(err))

		return false
	}

	return chain.Status == "expired"
}

// chainIDs indexes a chain listing: a chain is addressable by its root or its
// live head.
func chainIDs(chains []clients.ChainRow) map[string]bool {
	ids := make(map[string]bool, len(chains)*2)
	for _, c := range chains {
		if c.ChainRootID != "" {
			ids[c.ChainRootID] = true
		}
		if c.ID != "" {
			ids[c.ID] = true
		}
	}

	return ids
}

// anyListed reports whether any of the documents is in the listing's index.
func anyListed(docs []string, listed map[string]bool) bool {
	for _, doc := range docs {
		if listed[doc] {
			return true
		}
	}

	return false
}

// withoutDestroyedChains drops a TERMINAL envelope none of whose documents
// resolve in the live chain listing any more: retention has destroyed the
// storage and the durable record's home is history, so a live-looking row would
// only offer actions that answer 410 Gone. Three deliberate keeps, each earning
// its place: an envelope with no documents yet is a row in its own right (a
// draft being built); a NON-terminal envelope stays on the dashboard even over
// deleted bytes, as a closed row (see markFilesDeleted); and when the chain
// listing is empty nothing is dropped, so a listing hiccup degrades to showing
// every row instead of an empty dashboard. The caller gives it only a listing read
// far enough to tell (see wholeListing).
func withoutDestroyedChains(envs []clients.Summary, chains []clients.ChainRow) []clients.Summary {
	if len(envs) == 0 || len(chains) == 0 {
		return envs
	}

	live := chainIDs(chains)

	out := make([]clients.Summary, 0, len(envs))
	for _, e := range envs {
		if terminalEnvelope[e.Status] && len(e.DocIDs) > 0 && !anyListed(e.DocIDs, live) {
			continue
		}
		out = append(out, e)
	}

	return out
}

// withRetention stamps each envelope with the auto-delete instant of the SOONEST
// of its documents, taken from the chain listing this same read already fetched.
// The chain list is the one before envelope-covered chains are subtracted —
// which is the point: those are exactly the documents whose retention no other row
// is left to state.
//
// The soonest wins because it is the one that decides when the envelope stops
// being about anything. An envelope whose documents are all unknown here keeps the
// field empty rather than claiming an unbounded life.
func withRetention(envs []clients.Summary, chains []clients.ChainRow) []clients.Summary {
	if len(envs) == 0 || len(chains) == 0 {
		return envs
	}

	// A chain is addressable by its root or its live head; an envelope references
	// the root, but match both so a head-referencing envelope resolves too.
	until := make(map[string]time.Time, len(chains)*2)
	for _, c := range chains {
		if c.RetentionUntil.IsZero() {
			continue
		}
		for _, id := range []string{c.ChainRootID, c.ID} {
			if id == "" {
				continue
			}
			if cur, seen := until[id]; !seen || c.RetentionUntil.Before(cur) {
				until[id] = c.RetentionUntil
			}
		}
	}

	out := make([]clients.Summary, 0, len(envs))
	for _, e := range envs {
		var soonest time.Time
		for _, doc := range e.DocIDs {
			t, ok := until[doc]
			if !ok {
				continue
			}
			if soonest.IsZero() || t.Before(soonest) {
				soonest = t
			}
		}
		if !soonest.IsZero() {
			e.RetentionUntil = soonest.UTC().Format(time.RFC3339)
		}
		out = append(out, e)
	}

	return out
}

// latestPerChain keeps one envelope row per document chain: a document's row is
// the envelope that last acted on it, and any other envelope over the same
// document is dropped, so one document can never occupy several rows at once.
// A cancelled envelope never hides one that is not cancelled, however late it
// acted: the other may still be out for signing. A document with cancelled
// envelopes only keeps the latest of them.
// Signing a document more than once would otherwise add a row each time while
// the document itself stays single.
//
// An envelope carrying several documents survives while it is the most recent
// for at least one of them — it is still that document's home, and dropping it
// would leave the document with no row at all. An envelope with nothing attached
// yet (created, not sent) is always kept: it is a row in its own right and there
// is no document to collapse it against.
//
// Input order is preserved, so the caller's ordering (most recently touched
// first) survives untouched.
func latestPerChain(envs []clients.Summary) []clients.Summary {
	home := make(map[string]clients.Summary, len(envs))
	for _, e := range envs {
		for _, doc := range e.DocIDs {
			if cur, seen := home[doc]; !seen || hides(e, cur) {
				home[doc] = e
			}
		}
	}

	keep := make(map[string]bool, len(home))
	for _, e := range home {
		keep[e.ID] = true
	}

	out := make([]clients.Summary, 0, len(envs))
	for _, e := range envs {
		if len(e.DocIDs) == 0 || keep[e.ID] {
			out = append(out, e)
		}
	}

	return out
}

// hides reports whether a is a document's row in place of b.
func hides(a, b clients.Summary) bool {
	if cancelled := a.Status == "cancelled"; cancelled != (b.Status == "cancelled") {
		return !cancelled
	}

	return actedLater(a, b)
}

// actedLater reports whether a was mutated more recently than b, falling back to
// the identifier so the choice is stable when two envelopes share a timestamp
// (identifiers are time-ordered, so the larger one was created later).
func actedLater(a, b clients.Summary) bool {
	if a.UpdatedAt != b.UpdatedAt {
		return a.UpdatedAt > b.UpdatedAt
	}

	return a.ID > b.ID
}
