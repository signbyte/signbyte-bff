package routes

import (
	"net/http"
	"testing"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// Why a signing failed reaches the browser from both routes that answer a
// signing's state, and only when the orchestrator says it.
func TestSigningFailureReasonReachesTheBrowser(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer string
		want   string
	}{
		{
			"the provider refused",
			`{"jobId":"job-1","state":"FAILED","error":{"code":"err:signing:providerRefused","providerMessage":"Forbidden"}}`,
			`"error":{"code":"err:signing:providerRefused","providerMessage":"Forbidden"}`,
		},
		{
			"no message of the provider",
			`{"jobId":"job-1","state":"FAILED","error":{"code":"err:upstream:unavailable"}}`,
			`"error":{"code":"err:upstream:unavailable"}`,
		},
		{
			"cancelled while confirming",
			`{"jobId":"job-1","state":"FAILED","error":{"code":"err:signing:envelopeCancelled"}}`,
			`"error":{"code":"err:signing:envelopeCancelled"}`,
		},
		{
			"declined while confirming",
			`{"jobId":"job-1","state":"FAILED","error":{"code":"err:signing:envelopeDeclined"}}`,
			`"error":{"code":"err:signing:envelopeDeclined"}`,
		},
		{
			"expired while confirming",
			`{"jobId":"job-1","state":"FAILED","error":{"code":"err:signing:envelopeExpired"}}`,
			`"error":{"code":"err:signing:envelopeExpired"}`,
		},
		{
			"signed already",
			`{"jobId":"job-1","state":"FAILED","error":{"code":"err:signing:slotSigned"}}`,
			`"error":{"code":"err:signing:slotSigned"}`,
		},
		{"no reason", `{"jobId":"job-1","state":"SIGNING"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := api.TestApp(t)
			qt.Assert(t, qt.IsNil(Init(app)))
			app.SetSignflow(clients.NewSignflow(&routingDoer{routes: []routedResponse{
				{method: http.MethodGet, contains: "/api/v1/signings/job-1/status", status: 200, body: []byte(tc.answer)},
				{method: http.MethodPost, contains: "/api/v1/signings/job-1/client-signature", status: 200, body: []byte(tc.answer)},
			}}, "http://signflow:8080", "svc:signflow"))

			const sid = "failed-sid"
			putSession(t, app, sid)

			ta := azugo.NewTestApp(app.App)
			ta.Start(t)
			defer ta.Stop()

			client := ta.TestClient()
			check := func(resp *fasthttp.Response, err error) {
				t.Helper()
				qt.Assert(t, qt.IsNil(err))
				defer fasthttp.ReleaseResponse(resp)
				qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
				body := string(resp.Body())
				if tc.want == "" {
					qt.Check(t, qt.Not(qt.StringContains(body, `"error"`)))

					return
				}
				qt.Check(t, qt.StringContains(body, tc.want))
			}

			check(client.Get("/api/portal/v1/signings/job-1/status", client.WithCookie("portal_session", sid)))
			check(client.PostJSON("/api/portal/v1/signings/job-1/client-signature",
				map[string]any{"signatures": []map[string]string{{"documentId": "doc-1", "signatureValue": "c2ln"}}},
				client.WithCookie("portal_session", sid)))
		})
	}
}
