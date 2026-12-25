package routes

import (
	"encoding/json"
	"testing"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// Sending an envelope whose document is already out for another signing reaches
// the browser as the envelope service answered it: 409 with its code, and
// nothing of what it said for the services behind the edge.
func TestSendRefusedForADocumentInAnotherSigning(t *testing.T) {
	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	app.SetEnvelope(clients.NewEnvelope(
		&stubDoer{status: fasthttp.StatusConflict, body: []byte(
			`{"type":"about:blank","title":"The document is in another signing","status":409,` +
				`"code":"err:document:inAnotherSigning","detail":"held by env-other",` +
				`"source":"document-store","trace_id":"t-1",` +
				`"chain":[{"service":"document-store","code":"err:document:inAnotherSigning","status":409}]}`)},
		"http://envelope:8080", "svc:envelope",
	))

	const sid = "held-sid"
	putSession(t, app, sid)

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	defer ta.Stop()

	tc := ta.TestClient()
	resp, err := tc.Post("/api/portal/v1/envelopes/env-1/send", nil, tc.WithCookie("portal_session", sid))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusConflict))

	raw, err := resp.BodyUncompressed()
	qt.Assert(t, qt.IsNil(err))

	var body map[string]any
	qt.Assert(t, qt.IsNil(json.Unmarshal(raw, &body)))
	qt.Check(t, qt.Equals(body["code"], any("err:document:inAnotherSigning")))

	for _, internal := range []string{"env-other", "held by", "document-store", `"chain"`, `"source"`, `"detail"`} {
		qt.Check(t, qt.Not(qt.StringContains(string(raw), internal)))
	}
}
