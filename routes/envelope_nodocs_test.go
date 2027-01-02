package routes

import (
	"context"
	"net/http"
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"
	"github.com/signbyte/signbyte-bff/session"
)

// With no document service two documents cannot be bundled: the create answers
// that composition is not configured and stores nothing. A create that needs no
// bundle still reaches the envelope service.
func TestCreateEnvelopeWithoutADocumentService(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		status int
		calls  int
	}{
		{"two documents", `{"documents":["doc-1","doc-2"]}`, fasthttp.StatusServiceUnavailable, 0},
		{"one document", `{"documents":["doc-1"]}`, fasthttp.StatusCreated, 1},
		{"no document", `{}`, fasthttp.StatusCreated, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := api.TestApp(t)
			qt.Assert(t, qt.IsNil(Init(app)))
			doer := &routingDoer{routes: []routedResponse{
				{method: http.MethodPost, contains: "/api/v1/envelopes", status: 201, body: []byte(`{"id":"env-1","status":"draft","version":1}`)},
			}}
			app.SetEnvelope(clients.NewEnvelope(doer, "http://envelope:8080", "svc:envelope"))
			// No SetDocuments call: r.Documents() stays nil.

			const sid = "nodocs-sid"
			qt.Assert(t, qt.IsNil(app.Sessions().PutSession(context.Background(), sid, &session.Session{
				Subject: "user-1", AccessToken: "tok", AccessExpiry: 1 << 62,
			})))

			ta := azugo.NewTestApp(app.App)
			ta.Start(t)
			defer ta.Stop()

			client := ta.TestClient()
			resp, err := client.Post("/api/portal/v1/envelopes", []byte(tc.body), client.WithCookie("portal_session", sid))
			qt.Assert(t, qt.IsNil(err))
			defer fasthttp.ReleaseResponse(resp)

			qt.Check(t, qt.Equals(resp.StatusCode(), tc.status), qt.Commentf("%s", resp.Body()))
			if tc.status == fasthttp.StatusServiceUnavailable {
				qt.Check(t, qt.StringContains(string(resp.Body()), "err:document:notConfigured"))
			}
			qt.Check(t, qt.HasLen(doer.calls, tc.calls))
		})
	}
}
