package routes

import (
	"bytes"
	"context"
	"mime/multipart"
	"net"
	"net/http"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-authbyte/authclient"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"
)

// heldVerifyDoer is a signing service that holds every check until release is
// closed, and says on entered that one has reached it.
type heldVerifyDoer struct {
	entered chan struct{}
	release chan struct{}
}

func (s *heldVerifyDoer) DoServiceWithTimeout(context.Context, time.Duration, string, string, string, string, http.Header, []byte) (*authclient.BackgroundResponse, error) {
	s.entered <- struct{}{}
	select {
	case <-s.release:
	case <-time.After(15 * time.Second):
		// A check that should have been refused: let it end, so the test fails.
	}

	return &authclient.BackgroundResponse{StatusCode: 200, Header: http.Header{}, Body: []byte(sampleV2Report)}, nil
}

// heldVerifyEdge is the edge behind trustedProxy with a signing service that
// holds its checks, and limits by rate far out of the way.
func heldVerifyEdge(t *testing.T) (*api.App, *heldVerifyDoer) {
	t.Helper()

	t.Setenv("VERIFY_RATE_PER_MINUTE", "600")
	t.Setenv("VERIFY_RATE_BURST", "100")
	t.Setenv("REVERSE_PROXY_TRUSTED_IPS", trustedProxy)

	held := &heldVerifyDoer{entered: make(chan struct{}, 16), release: make(chan struct{})}
	app := api.TestApp(t)
	app.SetVerify(clients.NewVerify(held, "http://signer:8080", "svc:eparaksts-signer"))
	qt.Assert(t, qt.IsNil(Init(app)))

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)
	app.RouterOptions().Proxy.TrustAll = false

	return app, held
}

// answered is what one check came back with.
type answered struct {
	status     int
	retryAfter string
	body       string
}

// checkFrom sends body to the public check as the client the trusted proxy names.
func checkFrom(app *api.App, client, contentType string, body []byte) answered {
	req := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(req)
	req.Header.SetMethod(fasthttp.MethodPost)
	req.SetRequestURI("/api/portal/v1/verify")
	req.Header.Set("X-Forwarded-For", client)
	req.Header.SetContentType(contentType)
	req.SetBody(body)

	ctx := new(fasthttp.RequestCtx)
	ctx.Init(req, &net.TCPAddr{IP: net.ParseIP(trustedProxy)}, nil)
	app.Handler(ctx)

	return answered{
		status:     ctx.Response.StatusCode(),
		retryAfter: string(ctx.Response.Header.Peek("Retry-After")),
		body:       string(ctx.Response.Body()),
	}
}

// signedUpload is a multipart body with one signed PDF.
func signedUpload(t *testing.T) (string, []byte) {
	t.Helper()

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("file", "signed.pdf")
	qt.Assert(t, qt.IsNil(err))
	_, err = part.Write(signedSamplePDF())
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(w.Close()))

	return w.FormDataContentType(), buf.Bytes()
}

// hold starts a check from client and returns once it is at the signing service.
func hold(t *testing.T, app *api.App, held *heldVerifyDoer, client, contentType string, body []byte) <-chan answered {
	t.Helper()

	done := make(chan answered, 1)
	go func() { done <- checkFrom(app, client, contentType, body) }()
	select {
	case <-held.entered:
	case got := <-done:
		t.Fatalf("the check from %s did not reach the signing service: %d %s", client, got.status, got.body)
	case <-time.After(10 * time.Second):
		t.Fatalf("the check from %s did not reach the signing service", client)
	}

	return done
}

// An IPv6 client is counted by its /64 network, which is what one subscriber is
// given: another address in it spends the same allowance. An IPv4 address is
// counted by itself, in whichever of its two forms it comes, and the recorded
// event names the address as it was.
func TestVerifyRateLimitCountsAnIPv6NetworkAsOneClient(t *testing.T) {
	app, sink := oneVerifyEdge(t)
	from := func(client string) int {
		return verifyFrom(app, trustedProxy, map[string]string{"X-Forwarded-For": client})
	}

	qt.Check(t, qt.Equals(from("2001:db8:1:2::1"), fasthttp.StatusServiceUnavailable))
	qt.Check(t, qt.Equals(from("2001:db8:1:2:ffff:ffff:ffff:ffff"), fasthttp.StatusTooManyRequests))
	qt.Check(t, qt.Equals(from("2001:db8:1:3::1"), fasthttp.StatusServiceUnavailable))

	// IPv4 written as IPv6 is not one /64 of all of IPv4.
	qt.Check(t, qt.Equals(from("::ffff:198.51.100.1"), fasthttp.StatusServiceUnavailable))
	qt.Check(t, qt.Equals(from("::ffff:198.51.100.2"), fasthttp.StatusServiceUnavailable))
	qt.Check(t, qt.Equals(from("198.51.100.2"), fasthttp.StatusTooManyRequests))

	events := sink.all()
	qt.Assert(t, qt.HasLen(events, 2))
	qt.Check(t, qt.Equals(events[0].IP, "2001:db8:1:2:ffff:ffff:ffff:ffff"))
}

func TestVerifyConcurrencyCountsAnIPv6NetworkAsOneClient(t *testing.T) {
	app, held := heldVerifyEdge(t)
	contentType, body := signedUpload(t)

	first := hold(t, app, held, "2001:db8:1:2::1", contentType, body)

	got := checkFrom(app, "2001:db8:1:2::2", contentType, body)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusTooManyRequests), qt.Commentf("%s", got.body))
	qt.Check(t, qt.StringContains(got.body, "err:verify:tooManyRequests"))

	other := hold(t, app, held, "2001:db8:1:3::1", contentType, body)

	close(held.release)
	qt.Check(t, qt.Equals((<-first).status, fasthttp.StatusOK))
	qt.Check(t, qt.Equals((<-other).status, fasthttp.StatusOK))
}
