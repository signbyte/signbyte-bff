package routes

import (
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-sec-events/secevents"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"
)

// originEdge is the edge as a deployment behind a TLS proxy names it, with a
// logged-in session ("test-sid") and a document service that bundles.
func originEdge(t *testing.T) *azugo.TestApp {
	t.Helper()

	app := api.TestApp(t)
	app.Config().PostLoginURL = "https://sign.example/app"
	app.Config().SigningReturnBaseURL = "https://return.example"
	qt.Assert(t, qt.IsNil(Init(app)))
	app.SetDocuments(clients.NewDocuments(
		&stubDoer{status: fasthttp.StatusCreated, body: []byte(`{"id":"cont-1","filename":"a.asice"}`)},
		"http://document:8080", "svc:document",
	))

	ta := loggedIn(t, app)
	ta.Start(t)
	t.Cleanup(ta.Stop)

	return ta
}

// A browser says who sent a request, and a write another origin's page sent is
// refused: behind the session, at the start of a sign-in and at the public verify
// alike. The same write from the application's own page, or from a caller that is
// no browser, is served.
func TestAWriteFromAnotherOriginIsRefused(t *testing.T) {
	routes := []struct {
		path string
		body string
		// served is what the route answers a write it lets through; the public
		// verify has no signing service in this test.
		served int
	}{
		{"/api/portal/v1/documents/bundle", `{"sourceIds":["s1","s2"]}`, fasthttp.StatusCreated},
		{"/api/portal/v1/login/start", "", fasthttp.StatusOK},
		{"/api/portal/v1/verify", "", fasthttp.StatusServiceUnavailable},
	}
	cases := []struct {
		name    string
		headers [][2]string
		refused bool
	}{
		{"cross-site", [][2]string{{"Sec-Fetch-Site", "cross-site"}}, true},
		{"same-site, a sibling host", [][2]string{{"Sec-Fetch-Site", "same-site"}}, true},
		{"only an Origin, of another host", [][2]string{{"Origin", "https://elsewhere.example"}}, true},
		{"only an Origin, of the own host over plain HTTP", [][2]string{{"Origin", "http://sign.example"}}, true},
		{"only an Origin, of the host asked over plain HTTP", [][2]string{{"Origin", "http://test"}}, true},
		{"only an opaque Origin", [][2]string{{"Origin", "null"}}, true},
		{"an opaque Origin of another site", [][2]string{{"Origin", "null"}, {"Sec-Fetch-Site", "cross-site"}}, true},
		{"same-origin", [][2]string{{"Sec-Fetch-Site", "same-origin"}}, false},
		{"only the own Origin", [][2]string{{"Origin", "https://sign.example"}}, false},
		{"only the signing return's Origin", [][2]string{{"Origin", "https://return.example"}}, false},
		{"the own Origin beside another site's mark", [][2]string{{"Origin", "https://sign.example"}, {"Sec-Fetch-Site", "cross-site"}}, false},
		{"no browser", nil, false},
	}
	for _, route := range routes {
		for _, tc := range cases {
			t.Run(route.path+", "+tc.name, func(t *testing.T) {
				client := originEdge(t).TestClient()
				opts := []azugo.TestClientOption{
					client.WithCookie("portal_session", "test-sid"),
					client.WithHeader("Content-Type", "application/json"),
				}
				for _, h := range tc.headers {
					opts = append(opts, client.WithHeader(h[0], h[1]))
				}

				resp, err := client.Post(route.path, []byte(route.body), opts...)
				qt.Assert(t, qt.IsNil(err))
				defer fasthttp.ReleaseResponse(resp)

				if !tc.refused {
					qt.Check(t, qt.Equals(resp.StatusCode(), route.served), qt.Commentf("%s", resp.Body()))

					return
				}
				qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusForbidden), qt.Commentf("%s", resp.Body()))
				qt.Check(t, qt.StringContains(string(resp.Body()), "err:request:forbidden"))
			})
		}
	}
}

// A read is served whoever sent it: a sign-in comes back as another site's
// redirect, and a link to this application may stand on any page.
func TestAReadFromAnotherOriginIsServed(t *testing.T) {
	tc := originEdge(t).TestClient()

	resp, err := tc.Get("/api/portal/v1/sign-in-methods", tc.WithHeader("Sec-Fetch-Site", "cross-site"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	qt.Check(t, qt.Not(qt.Equals(resp.StatusCode(), fasthttp.StatusForbidden)), qt.Commentf("%s", resp.Body()))
}

// The router redirects a path in the wrong case or with a trailing slash, and
// then answers the path as it was sent for the route. The event never repeats it.
func TestARefusedWriteToARedirectedPathNamesNoRoute(t *testing.T) {
	ta, sink := capturingEdge(t)
	tc := ta.TestClient()

	resp, err := tc.Post("/API/portal/v1/documents/words-of-the-sender/validate/", []byte(`{}`),
		tc.WithCookie("portal_session", "test-sid"),
		tc.WithHeader("Sec-Fetch-Site", "same-site"),
	)
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusForbidden))

	events := sink.all()
	qt.Assert(t, qt.HasLen(events, 1))
	reason, _ := events[0].Attributes[secevents.AttrReason].(string)
	qt.Check(t, qt.StringContains(reason, "no route"))
	qt.Check(t, qt.Not(qt.StringContains(reason, "words-of-the-sender")))
}
