package routes

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
)

// listingPage is a chain listing page of n documents named prefix-0, prefix-1
// and so on, newest first, with the given documents after them.
func listingPage(prefix string, n int, more ...string) []byte {
	start := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	ids := make([]string, 0, n+len(more))
	for i := range n {
		ids = append(ids, fmt.Sprintf("%s-%d", prefix, i))
	}
	ids = append(ids, more...)

	rows := make([]string, 0, len(ids))
	for i, id := range ids {
		rows = append(rows, fmt.Sprintf(`{"chainRootId":%q,"id":%q,"status":"signed","updatedAt":%q}`,
			id, id, start.Add(-time.Duration(i)*time.Second).Format(time.RFC3339Nano)))
	}

	return []byte(`{"chains":[` + strings.Join(rows, ",") + `],"count":` + fmt.Sprint(len(rows)) + `}`)
}

// pagedDashboard is a person with more documents than one listing page: a
// finished workflow over a document of the second page, and one over a document
// that no page holds.
func pagedDashboard(secondPage routedResponse) *routingDoer {
	secondPage.method, secondPage.contains = http.MethodGet, "after="

	return &routingDoer{routes: []routedResponse{
		{method: http.MethodGet, contains: "/api/v1/signing-tasks", status: 200, body: []byte(`{"tasks":[]}`)},
		{method: http.MethodGet, contains: "/api/v1/envelopes", status: 200, body: []byte(
			`{"envelopes":[` +
				`{"id":"env-old","status":"completed","version":4,"docIds":["doc-old"]},` +
				`{"id":"env-gone","status":"completed","version":4,"docIds":["doc-gone"]}` +
				`]}`)},
		secondPage,
		{method: http.MethodGet, contains: "view=chains", status: 200, body: listingPage("doc", 100)},
	}}
}

func listingCalls(doer *routingDoer) []string {
	var out []string
	for _, call := range doer.calls {
		if strings.Contains(call, "view=chains") {
			out = append(out, call)
		}
	}

	return out
}

// A finished workflow is dropped only when the whole listing does not hold its
// documents, not when its first page does not.
func TestDashboardReadsTheWholeListingBeforeDroppingARow(t *testing.T) {
	doer := pagedDashboard(routedResponse{status: 200, body: listingPage("older", 3, "doc-old")})

	body := getDashboard(t, doer)
	qt.Check(t, qt.StringContains(body, `"id":"env-old"`))
	qt.Check(t, qt.IsFalse(strings.Contains(body, `"id":"env-gone"`)), qt.Commentf("the row of destroyed files stayed"))
	// The rows of standalone documents stay those of the first page.
	qt.Check(t, qt.IsFalse(strings.Contains(body, `"chainRootId":"older-0"`)))

	calls := listingCalls(doer)
	qt.Assert(t, qt.Equals(len(calls), 2))
	// The second page starts where the first one ended.
	qt.Check(t, qt.StringContains(calls[1], "after=2026-08-01T11%3A58%3A21Z%7Cdoc-99"))
	qt.Check(t, qt.StringContains(calls[1], "limit=1000"))
}

// A listing that could not be read to its end says nothing about the documents
// it did not reach: their rows stay.
func TestDashboardKeepsRowsWhenTheListingCannotBeReadWhole(t *testing.T) {
	doer := pagedDashboard(routedResponse{status: 500, body: []byte(`{}`)})

	body := getDashboard(t, doer)
	qt.Check(t, qt.StringContains(body, `"id":"env-old"`))
	qt.Check(t, qt.StringContains(body, `"id":"env-gone"`))
}

// The reading stops at a bound, and past it too nothing is taken for gone.
func TestDashboardBoundsTheListingPages(t *testing.T) {
	doer := pagedDashboard(routedResponse{status: 200, body: listingPage("older", 1000)})

	body := getDashboard(t, doer)
	qt.Check(t, qt.StringContains(body, `"id":"env-gone"`))
	qt.Check(t, qt.Equals(len(listingCalls(doer)), 11))
}
