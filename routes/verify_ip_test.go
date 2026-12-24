package routes

import (
	"net"
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-sec-events/secevents"

	api "github.com/signbyte/signbyte-bff"
)

// trustedProxy is the one proxy the edge trusts in these tests.
const trustedProxy = "10.0.0.1"

// oneVerifyEdge is the edge behind trustedProxy, allowing one verify request per
// address, with every security event captured.
func oneVerifyEdge(t *testing.T) (*api.App, *captureSink) {
	t.Helper()

	t.Setenv("VERIFY_RATE_PER_MINUTE", "1")
	t.Setenv("VERIFY_RATE_BURST", "1")
	t.Setenv("REVERSE_PROXY_TRUSTED_IPS", trustedProxy)

	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	sink := &captureSink{}
	app.SetSecEvents(secevents.NewEmitter(sink))

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)
	// The test app trusts every proxy; these tests are about the one configured.
	app.RouterOptions().Proxy.TrustAll = false

	return app, sink
}

// verifyFrom sends one verify request on a connection from peer, with the given
// forwarded headers, and answers its status: 429 when the limit of its address is
// spent, else 503, as no signing service is configured.
func verifyFrom(app *api.App, peer string, headers map[string]string) int {
	req := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(req)
	req.Header.SetMethod(fasthttp.MethodPost)
	req.SetRequestURI("/api/portal/v1/verify")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	// The in-memory listener of the test server has no address, so the request
	// is handed to the handler with the peer it came from.
	ctx := new(fasthttp.RequestCtx)
	ctx.Init(req, &net.TCPAddr{IP: net.ParseIP(peer)}, nil)
	app.Handler(ctx)

	return ctx.Response.StatusCode()
}

// A caller that reaches the edge itself names no address but its own: what it
// writes in the forwarded headers does not give it another bucket.
func TestVerifyIgnoresForwardedHeadersFromAnUntrustedPeer(t *testing.T) {
	app, _ := oneVerifyEdge(t)
	from := func(peer, claimed string) int {
		return verifyFrom(app, peer, map[string]string{"X-Forwarded-For": claimed, "X-Real-IP": claimed})
	}

	qt.Check(t, qt.Equals(from("192.0.2.1", "198.51.100.1"), fasthttp.StatusServiceUnavailable))
	qt.Check(t, qt.Equals(from("192.0.2.1", "198.51.100.2"), fasthttp.StatusTooManyRequests))
	// Another peer has its own bucket, so the two above were not one shared one.
	qt.Check(t, qt.Equals(from("192.0.2.2", "198.51.100.1"), fasthttp.StatusServiceUnavailable))
}

// Behind the trusted proxy each client has its own bucket, named by the entry the
// proxy appended: what the client wrote before it moves nothing.
func TestVerifyKeysOnTheAddressTheTrustedProxyNames(t *testing.T) {
	app, sink := oneVerifyEdge(t)
	from := func(forwarded string) int {
		return verifyFrom(app, trustedProxy, map[string]string{"X-Forwarded-For": forwarded})
	}

	qt.Check(t, qt.Equals(from("198.51.100.1"), fasthttp.StatusServiceUnavailable))
	qt.Check(t, qt.Equals(from("198.51.100.2"), fasthttp.StatusServiceUnavailable))
	qt.Check(t, qt.Equals(from("203.0.113.9, 198.51.100.1"), fasthttp.StatusTooManyRequests))

	events := sink.all()
	qt.Assert(t, qt.HasLen(events, 1))
	qt.Check(t, qt.Equals(events[0].IP, "198.51.100.1"))
}
