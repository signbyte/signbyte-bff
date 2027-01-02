package routes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"
	"github.com/signbyte/signbyte-bff/session"
)

// faultySessions is a session store whose reads or writes of a session can be
// made to fail, standing for a backend that is unreachable or refuses writes.
type faultySessions struct {
	session.Store

	getErr error
	putErr error
}

func (f *faultySessions) GetSession(ctx context.Context, id string) (*session.Session, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}

	return f.Store.GetSession(ctx, id)
}

func (f *faultySessions) PutSession(ctx context.Context, id string, s *session.Session) error {
	if f.putErr != nil {
		return f.putErr
	}

	return f.Store.PutSession(ctx, id, s)
}

const faultSID = "fault-sid"

// faultApp starts the edge over a store that can be made to fail, holding one
// session, with a document service that records what it was asked.
func faultApp(t *testing.T, sess *session.Session) (*azugo.TestApp, *faultySessions, *stubDoer) {
	t.Helper()

	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))

	store := &faultySessions{Store: app.Sessions()}
	app.SetSessions(store)
	doer := &stubDoer{status: fasthttp.StatusOK, body: []byte(`{"id":"doc-1"}`)}
	app.SetDocuments(clients.NewDocuments(doer, "http://document:8080", "svc:document"))
	qt.Assert(t, qt.IsNil(store.Store.PutSession(context.Background(), faultSID, sess)))

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)

	return ta, store, doer
}

// faultAnswer is what a caller sees: the status, the body, whether the answer
// touches the session cookie and whether it expires it.
type faultAnswer struct {
	status  int
	body    string
	touched bool
	cleared bool
}

// faultRequest sends the session cookie the way the edge names it: prefixed over
// TLS, bare over plain HTTP in development.
func faultRequest(t *testing.T, ta *azugo.TestApp, method, path string, tls ...bool) faultAnswer {
	t.Helper()

	tc := ta.TestClient()
	name := "portal_session"
	var opts []azugo.TestClientOption
	if len(tls) > 0 && tls[0] {
		name = "__Host-" + name
		opts = append(opts, overTLS(tc))
	}
	opts = append(opts, tc.WithCookie(name, faultSID))

	var (
		resp *fasthttp.Response
		err  error
	)
	if method == fasthttp.MethodPost {
		resp, err = tc.Post(path, []byte(`{}`), opts...)
	} else {
		resp, err = tc.Get(path, opts...)
	}
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	got := faultAnswer{status: resp.StatusCode(), body: string(resp.Body())}
	if c, ok := answerCookies(t, resp)[name]; ok {
		got.touched = true
		got.cleared = len(c.Value()) == 0 && c.Expire().Before(time.Now())
	}

	return got
}

func liveSession() *session.Session {
	return &session.Session{Subject: "user-1", AccessToken: "tok", AccessExpiry: 1 << 62}
}

// A session that cannot be read is not a session that has ended: the request is
// refused as unavailable, nothing is done on anyone's behalf, and the browser
// keeps its cookie, so the same session serves again once the store answers.
func TestASessionStoreFaultDoesNotSignOut(t *testing.T) {
	ta, store, doer := faultApp(t, liveSession())

	store.getErr = errors.New("dial tcp: connection refused")
	got := faultRequest(t, ta, fasthttp.MethodGet, "/api/portal/v1/documents/doc-1")
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", got.body))
	qt.Check(t, qt.StringContains(got.body, "err:session:unavailable"))
	qt.Check(t, qt.IsFalse(strings.Contains(got.body, "connection refused")))
	qt.Check(t, qt.IsFalse(got.touched))
	qt.Check(t, qt.Equals(doer.lastURL, ""))

	store.getErr = nil
	got = faultRequest(t, ta, fasthttp.MethodGet, "/api/portal/v1/documents/doc-1")
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusOK), qt.Commentf("%s", got.body))
}

// A session the store does not hold is over: refused and its cookie cleared.
func TestAMissingSessionSignsOut(t *testing.T) {
	for name, tls := range map[string]bool{"plain": false, "tls": true} {
		t.Run(name, func(t *testing.T) {
			ta, store, doer := faultApp(t, liveSession())

			store.getErr = session.ErrNotFound
			got := faultRequest(t, ta, fasthttp.MethodGet, "/api/portal/v1/documents/doc-1", tls)
			qt.Check(t, qt.Equals(got.status, fasthttp.StatusUnauthorized), qt.Commentf("%s", got.body))
			qt.Check(t, qt.IsTrue(got.cleared))
			qt.Check(t, qt.Equals(doer.lastURL, ""))
		})
	}
}

// A person who asks to sign out while the store cannot be read still loses the
// cookie: the browser must not be signed in again when the store is back.
func TestSigningOutDuringAStoreFaultDropsTheCookie(t *testing.T) {
	ta, store, _ := faultApp(t, liveSession())

	store.getErr = errors.New("i/o timeout")
	got := faultRequest(t, ta, fasthttp.MethodPost, "/api/portal/v1/logout", true)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", got.body))
	qt.Check(t, qt.IsTrue(got.cleared))
}

// A refreshed session that cannot be written back is the store's fault too, not
// an ended session.
func TestAStoreThatRefusesTheRefreshedSessionDoesNotSignOut(t *testing.T) {
	as := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok-2","token_type":"DPoP","expires_in":300,"refresh_token":"refresh-2"}`))
	}))
	t.Cleanup(as.Close)
	t.Setenv("AUTH_INTERNAL_URL", as.URL)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))
	stored, err := session.MarshalKey(key)
	qt.Assert(t, qt.IsNil(err))

	for _, route := range []struct{ method, path string }{
		{fasthttp.MethodGet, "/api/portal/v1/documents/doc-1"},
		{fasthttp.MethodGet, "/api/portal/v1/me"},
		{fasthttp.MethodPost, "/api/portal/v1/session/refresh"},
	} {
		t.Run(route.path, func(t *testing.T) {
			ta, store, doer := faultApp(t, &session.Session{
				Subject: "user-1", AccessToken: "tok", AccessExpiry: 1, RefreshToken: "refresh-1", Key: stored,
			})

			store.putErr = errors.New("READONLY You can't write against a read only replica")
			got := faultRequest(t, ta, route.method, route.path)
			qt.Check(t, qt.Equals(got.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", got.body))
			qt.Check(t, qt.StringContains(got.body, "err:session:unavailable"))
			qt.Check(t, qt.IsFalse(got.touched))
			qt.Check(t, qt.Equals(doer.lastURL, ""))
		})
	}
}
