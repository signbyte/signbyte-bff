package routes

import (
	"context"
	"net/http"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	authclient "github.com/gmb-lib/go-authbyte/authclient"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"
)

// fillingDoer answers at once, and takes every place there is first.
type fillingDoer struct {
	verifyStubDoer

	fill func()
}

func (f *fillingDoer) DoServiceWithTimeout(ctx context.Context, timeout time.Duration, audience, scope, method, url string, header http.Header, body []byte) (*authclient.BackgroundResponse, error) {
	if f.fill != nil {
		f.fill()
	}

	return f.verifyStubDoer.DoServiceWithTimeout(ctx, timeout, audience, scope, method, url, header, body)
}

// onePlace is the edge with one place to compute in, waited for only briefly.
func onePlace(t *testing.T, signer clients.ServiceDoer) (*api.App, *router) {
	t.Helper()

	t.Setenv("VERIFY_RATE_PER_MINUTE", "600")
	t.Setenv("VERIFY_RATE_BURST", "100")
	t.Setenv("VERIFY_CHECKS_AT_ONCE", "1")

	app := api.TestApp(t)
	app.SetVerify(clients.NewVerify(signer, "http://signer:8080", "svc:eparaksts-signer"))
	r, err := register(app)
	qt.Assert(t, qt.IsNil(err))
	r.checkWait, r.coverageWait = 200*time.Millisecond, 200*time.Millisecond

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)

	return app, r
}

// A check waits for a place to look at the file: one that comes free in time is
// taken, and without one the answer is "busy" and nothing is asked of anyone.
func TestVerifyWaitsForAPlaceToCheckIn(t *testing.T) {
	signer := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
	app, r := onePlace(t, signer)
	contentType, body := signedUpload(t)

	r.verifyPlaces <- struct{}{}
	got := checkFrom(app, "198.51.100.1", contentType, body)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", got.body))
	qt.Check(t, qt.StringContains(got.body, "err:verify:busy"))
	qt.Check(t, qt.Equals(got.retryAfter, "5"))
	qt.Check(t, qt.Equals(signer.calls, 0))

	r.checkWait = 10 * time.Second
	time.AfterFunc(100*time.Millisecond, func() { <-r.verifyPlaces })
	got = checkFrom(app, "198.51.100.1", contentType, body)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusOK), qt.Commentf("%s", got.body))
	// The place was given back.
	qt.Check(t, qt.HasLen(r.verifyPlaces, 0))
}

// When no place comes free to read which files the signatures cover, the answer
// is "busy", never a verdict without the list.
func TestVerifyAnswersBusyWithoutTheListOfUnsignedFiles(t *testing.T) {
	signer := &fillingDoer{verifyStubDoer: verifyStubDoer{status: 200, body: []byte(sampleV2Report)}}
	app, r := onePlace(t, signer)
	contentType, body := signedUpload(t)
	signer.fill = func() { r.verifyPlaces <- struct{}{} }

	got := checkFrom(app, "198.51.100.1", contentType, body)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", got.body))
	qt.Check(t, qt.StringContains(got.body, "err:verify:busy"))
	qt.Check(t, qt.Equals(signer.calls, 1))
}
