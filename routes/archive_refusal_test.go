package routes

import (
	"net/http"
	"strings"
	"testing"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"
	"github.com/signbyte/signbyte-bff/session"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// relayedFromSigner is the hop chain the orchestrator adds to a problem it
// passes on from the signing service.
const relayedFromSigner = `"source":"signer","chain":[{"service":"signer"},{"service":"signflow"}]`

// postArchive drives the archive-timestamp route over an orchestrator answering
// with the given status and body, and returns what the browser receives.
func postArchive(t *testing.T, status int, answer string) (int, string) {
	t.Helper()

	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	app.SetSignflow(clients.NewSignflow(&routingDoer{routes: []routedResponse{
		{method: http.MethodPost, contains: "/api/v1/archive-timestamps", status: status, body: []byte(answer)},
	}}, "http://signflow:8080", "svc:signflow"))

	const sid = "arch-refused-sid"
	putCapabilitySession(t, app, sid, &session.Capabilities{AuthCertificate: "MIIauth", SealsKnown: true})

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	defer ta.Stop()

	tc := ta.TestClient()
	resp, err := tc.PostJSON("/api/portal/v1/documents/doc-1/archive-timestamp", map[string]any{},
		tc.WithCookie("portal_session", sid),
	)
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode(), string(resp.Body())
}

// When the signing provider refuses an archive timestamp, the browser gets the
// code and the provider's own message, and nothing of the services behind.
func TestArchiveTimestampProviderRefusalReachesTheBrowser(t *testing.T) {
	for _, code := range []string{
		"err:signing:providerRefused",
		"err:signing:timestampNotAuthorised",
		// A code a deployment names in its own message list.
		"err:signing:revocationUnavailable",
	} {
		t.Run(code, func(t *testing.T) {
			status, body := postArchive(t, fasthttp.StatusUnprocessableEntity,
				`{"code":"`+code+`","title":"Unprocessable entity","status":422,`+
					`"detail":"The provider says no",`+relayedFromSigner+`}`)

			qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity))
			qt.Check(t, qt.StringContains(body, `"code":"`+code+`"`))
			qt.Check(t, qt.StringContains(body, `"detail":"The provider says no"`))
			qt.Check(t, qt.Not(qt.StringContains(body, `"source"`)))
			qt.Check(t, qt.Not(qt.StringContains(body, `"chain"`)))
		})
	}
}

// Every other failure of the route keeps its detail inside; its code still
// reaches the browser unchanged.
func TestArchiveTimestampOtherDetailsStayInside(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		code    string
		relayed bool
		outer   int
	}{
		{"the orchestrator's own refusal", 422, "err:signing:notArchivable", false, 422},
		{"the signing service rejects the upload", 422, "err:signing:uploadRejected", true, 422},
		{"another 4xx of the signing domain", 404, "err:signing:notFound", true, 404},
		{"a server error", 502, "err:signing:internal", true, 502},
		{"the new file is not the same document", 422, "err:document:notTheSameDocument", true, 422},
		{"the head moved", 409, "err:document:headMoved", true, 409},
		{"the chain advanced", 409, "err:document:chainAdvanced", false, 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := ""
			if tc.relayed {
				chain = "," + relayedFromSigner
			}
			status, body := postArchive(t, tc.status,
				`{"code":"`+tc.code+`","title":"Refused","detail":"internal words"`+chain+`}`)

			qt.Check(t, qt.Equals(status, tc.outer))
			qt.Check(t, qt.StringContains(body, `"code":"`+tc.code+`"`))
			qt.Check(t, qt.IsFalse(strings.Contains(body, "internal words")), qt.Commentf("body: %s", body))
		})
	}
}
