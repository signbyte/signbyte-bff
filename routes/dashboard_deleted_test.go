package routes

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// getDashboard reads the composed view over the given envelope-service and
// document-service answers, and returns the raw body.
func getDashboard(t *testing.T, doer *routingDoer) string {
	t.Helper()

	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	app.SetEnvelope(clients.NewEnvelope(doer, "http://envelope:8080", "svc:envelope"))
	app.SetDocuments(clients.NewDocuments(doer, "http://document:8080", "svc:document"))

	const sid = "dash-deleted-sid"
	putSession(t, app, sid)

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	defer ta.Stop()

	tc := ta.TestClient()
	resp, err := tc.Get("/api/portal/v1/dashboard", tc.WithCookie("portal_session", sid))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))

	return string(resp.Body())
}

func chainAnswer(doc string, status int, state string) routedResponse {
	return routedResponse{
		method: http.MethodGet, contains: "/api/v1/documents/" + doc + "/chain", status: status,
		body: []byte(`{"chainRootId":"` + doc + `","id":"` + doc + `","status":"` + state + `"}`),
	}
}

func chainQuestions(doer *routingDoer) int {
	n := 0
	for _, call := range doer.calls {
		if strings.HasSuffix(call, "/chain") {
			n++
		}
	}

	return n
}

// An open workflow over deleted bytes is marked, on the owner's row and on an
// invited signer's.
func TestDashboardMarksOpenRowsWhoseFilesAreDeleted(t *testing.T) {
	doer := &routingDoer{routes: []routedResponse{
		{method: http.MethodGet, contains: "/api/v1/signing-tasks", status: 200, body: []byte(
			`{"tasks":[{"envelope":{"id":"env-task","status":"sent","version":1,"docIds":["doc-t"]},"slotId":"s-2"}]}`)},
		{method: http.MethodGet, contains: "/api/v1/envelopes", status: 200, body: []byte(
			`{"envelopes":[{"id":"env-own","status":"in_progress","version":2,"docIds":["doc-a","doc-b"]}]}`)},
		// An empty listing: every chain of this person has expired.
		{method: http.MethodGet, contains: "view=chains", status: 200, body: []byte(`{"chains":[],"count":0}`)},
		chainAnswer("doc-t", 200, "expired"),
		chainAnswer("doc-a", 200, "expired"),
		chainAnswer("doc-b", 200, "expired"),
	}}

	body := getDashboard(t, doer)
	qt.Check(t, qt.Equals(strings.Count(body, `"filesDeleted":true`), 2), qt.Commentf("body: %s", body))
}

// A row is never marked unless every one of its documents is known to be deleted.
func TestDashboardDoesNotMarkWhatItCannotKnow(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  string
		docs    string
		answers []routedResponse
	}{
		{"missing from the listing but kept", "sent", `["doc-1"]`, []routedResponse{chainAnswer("doc-1", 200, "signed")}},
		{"not found", "sent", `["doc-1"]`, []routedResponse{chainAnswer("doc-1", 404, "")}},
		{"server error", "sent", `["doc-1"]`, []routedResponse{chainAnswer("doc-1", 500, "")}},
		{"one of two is kept", "sent", `["doc-1","doc-2"]`, []routedResponse{
			chainAnswer("doc-1", 200, "expired"), chainAnswer("doc-2", 200, "signed"),
		}},
		{"one of two is listed", "sent", `["doc-1","doc-listed"]`, []routedResponse{chainAnswer("doc-1", 200, "expired")}},
		{"a draft with no documents", "draft", `[]`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doer := &routingDoer{routes: append([]routedResponse{
				{method: http.MethodGet, contains: "/api/v1/signing-tasks", status: 200, body: []byte(`{"tasks":[]}`)},
				{method: http.MethodGet, contains: "/api/v1/envelopes", status: 200, body: []byte(
					`{"envelopes":[{"id":"env-1","status":"` + tc.status + `","version":1,"docIds":` + tc.docs + `}]}`)},
				{method: http.MethodGet, contains: "view=chains", status: 200, body: []byte(
					`{"chains":[{"chainRootId":"doc-listed","id":"doc-listed","status":"received"}],"count":1}`)},
			}, tc.answers...)}

			body := getDashboard(t, doer)
			qt.Check(t, qt.StringContains(body, `"env-1"`))
			qt.Check(t, qt.Not(qt.StringContains(body, "filesDeleted")))
		})
	}
}

// One read asks about a bounded number of documents; the rows past it stay as
// they are.
func TestDashboardBoundsItsDocumentQuestions(t *testing.T) {
	rows := make([]string, 0, maxDocumentQuestions+5)
	answers := make([]routedResponse, 0, maxDocumentQuestions+5)
	for i := range maxDocumentQuestions + 5 {
		doc := fmt.Sprintf("doc-%02d", i)
		rows = append(rows, fmt.Sprintf(`{"id":"env-%02d","status":"sent","version":1,"docIds":["%s"]}`, i, doc))
		answers = append(answers, chainAnswer(doc, 200, "expired"))
	}
	doer := &routingDoer{routes: append([]routedResponse{
		{method: http.MethodGet, contains: "/api/v1/signing-tasks", status: 200, body: []byte(`{"tasks":[]}`)},
		{method: http.MethodGet, contains: "/api/v1/envelopes", status: 200, body: []byte(
			`{"envelopes":[` + strings.Join(rows, ",") + `]}`)},
		{method: http.MethodGet, contains: "view=chains", status: 200, body: []byte(`{"chains":[],"count":0}`)},
	}, answers...)}

	body := getDashboard(t, doer)
	qt.Check(t, qt.Equals(chainQuestions(doer), maxDocumentQuestions))
	qt.Check(t, qt.Equals(strings.Count(body, `"filesDeleted":true`), maxDocumentQuestions))
}

// A finished workflow is never marked, and nothing is asked about its documents.
func TestDashboardNeverMarksAFinishedRow(t *testing.T) {
	for _, status := range []string{"completed", "declined", "cancelled", "expired"} {
		t.Run(status, func(t *testing.T) {
			doer := &routingDoer{routes: []routedResponse{
				{method: http.MethodGet, contains: "/api/v1/signing-tasks", status: 200, body: []byte(`{"tasks":[]}`)},
				{method: http.MethodGet, contains: "/api/v1/envelopes", status: 200, body: []byte(
					`{"envelopes":[{"id":"env-1","status":"` + status + `","version":1,"docIds":["doc-1"]}]}`)},
				{method: http.MethodGet, contains: "view=chains", status: 200, body: []byte(`{"chains":[],"count":0}`)},
				chainAnswer("doc-1", 200, "expired"),
			}}

			body := getDashboard(t, doer)
			qt.Check(t, qt.StringContains(body, `"env-1"`))
			qt.Check(t, qt.Not(qt.StringContains(body, "filesDeleted")))
			qt.Check(t, qt.Equals(chainQuestions(doer), 0))
		})
	}
}
