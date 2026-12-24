package routes

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-authbyte/authclient"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

const downloadPath = "/api/portal/v1/documents/doc-1/download"

// storeServing is a document service that answers a content read with the body made by
// body, declaring declared as its length (the empty string declares none).
type storeServing struct {
	doer   *stubDoer
	closed atomic.Int32
}

func serves(body func() io.Reader, declared string) *storeServing {
	s := &storeServing{doer: &stubDoer{}}
	s.doer.stream = func(context.Context) (*authclient.StreamResponse, error) {
		h := http.Header{
			"Content-Type":        {"application/pdf"},
			"Content-Disposition": {`attachment; filename="contract.pdf"`},
		}
		if declared != "" {
			h.Set("Content-Length", declared)
		}

		return &authclient.StreamResponse{
			StatusCode: fasthttp.StatusOK, Header: h, Body: trackedBody{Reader: body(), closed: &s.closed},
		}, nil
	}

	return s
}

func downloadApp(t *testing.T, doer clients.Doer) *azugo.TestApp {
	t.Helper()
	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	app.SetDocuments(clients.NewDocuments(doer, "http://document:8080", "svc:document"))

	ta := loggedIn(t, app)
	ta.Start(t)
	t.Cleanup(ta.Stop)

	return ta
}

func get(ta *azugo.TestApp) (*fasthttp.Response, error) {
	return getPath(ta, downloadPath)
}

func getPath(ta *azugo.TestApp, path string) (*fasthttp.Response, error) {
	tc := ta.TestClient()

	return tc.Get(path, tc.WithCookie("portal_session", "test-sid"))
}

const extractPath = "/api/portal/v1/documents/cont-1/data-objects/report.pdf"

// An inner original of 16,777,217 and of 26,214,400 bytes arrives whole, relayed as a
// stream under the same deadline, with the review purpose on the call.
func TestExtractOfALargeInnerFileArrivesWhole(t *testing.T) {
	for _, size := range []int64{1, 16777217, 26214400} {
		store := serves(func() io.Reader { return pattern(size) }, strconv.FormatInt(size, 10))
		ta := downloadApp(t, store.doer)

		resp, err := getPath(ta, extractPath)
		qt.Assert(t, qt.IsNil(err), qt.Commentf("%d bytes", size))
		qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK), qt.Commentf("%d bytes", size))
		qt.Check(t, qt.Equals(int64(resp.Header.ContentLength()), size))
		qt.Check(t, qt.Equals(sha256.Sum256(resp.Body()), digestOfPattern(size)), qt.Commentf("%d bytes: the same bytes", size))
		qt.Check(t, qt.Equals(string(resp.Header.Peek("Content-Disposition")), `attachment; filename="contract.pdf"`))
		qt.Check(t, qt.Equals(string(resp.Header.Peek("X-Content-Type-Options")), "nosniff"))
		fasthttp.ReleaseResponse(resp)

		qt.Check(t, qt.DeepEquals(store.doer.streamDeadlines, []bool{true}))
		qt.Check(t, qt.Equals(store.doer.lastURL, "http://document:8080/api/v1/documents/cont-1/data-objects/report.pdf?conduit=review"))
		qt.Check(t, qt.Equals(int(store.closed.Load()), 1), qt.Commentf("%d bytes: the body was closed", size))
	}
}

// An inner file whose body ends early or runs long never ends as a short success.
func TestExtractOfABodyThatIsNotTheDeclaredLengthFails(t *testing.T) {
	for _, size := range []int64{100, 16777217} {
		for _, c := range []struct {
			name string
			body func() io.Reader
		}{
			{"one byte short", func() io.Reader { return pattern(size - 1) }},
			{"one byte long", func() io.Reader { return pattern(size + 1) }},
			{"one byte after the length", func() io.Reader { return io.MultiReader(pattern(size), pattern(1)) }},
		} {
			t.Run(strconv.FormatInt(size, 10)+" "+c.name, func(t *testing.T) {
				store := serves(c.body, strconv.FormatInt(size, 10))
				ta := downloadApp(t, store.doer)

				resp, err := getPath(ta, extractPath)
				if size <= copyChunk {
					qt.Assert(t, qt.IsNil(err))
					qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusBadGateway))
					qt.Check(t, qt.Equals(len(resp.Header.Peek("Content-Disposition")), 0))
					fasthttp.ReleaseResponse(resp)
				} else {
					if err == nil {
						fasthttp.ReleaseResponse(resp)
					}
					qt.Check(t, qt.IsNotNil(err), qt.Commentf("the receiver's read must fail"))
				}
				qt.Check(t, qt.Equals(int(store.closed.Load()), len(store.doer.streamDeadlines)), qt.Commentf("every body was closed"))
			})
		}
	}
}

// An inner file whose store declares no usable length is refused before the first byte.
func TestExtractWithoutADeclaredLengthIsRefused(t *testing.T) {
	store := serves(func() io.Reader { return pattern(10) }, "")
	ta := downloadApp(t, store.doer)

	resp, err := getPath(ta, extractPath)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusBadGateway))
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(int(store.closed.Load()), 1))
}

func digestOfPattern(n int64) [32]byte {
	h := sha256.New()
	_, _ = io.Copy(h, pattern(n))

	var out [32]byte
	copy(out[:], h.Sum(nil))

	return out
}

// A stored document of 16,777,217 and of 26,214,400 bytes arrives whole, relayed
// as a stream with the store's own type, filename and length.
func TestDownloadOfALargeDocumentArrivesWhole(t *testing.T) {
	for _, size := range []int64{1, 16777217, 26214400} {
		store := serves(func() io.Reader { return pattern(size) }, strconv.FormatInt(size, 10))
		ta := downloadApp(t, store.doer)

		resp, err := get(ta)
		qt.Assert(t, qt.IsNil(err), qt.Commentf("%d bytes", size))
		qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK), qt.Commentf("%d bytes", size))
		qt.Check(t, qt.Equals(int64(resp.Header.ContentLength()), size), qt.Commentf("%d bytes: the store's length", size))
		qt.Check(t, qt.Equals(int64(len(resp.Body())), size))
		qt.Check(t, qt.Equals(sha256.Sum256(resp.Body()), digestOfPattern(size)), qt.Commentf("%d bytes: the same bytes", size))
		qt.Check(t, qt.Equals(string(resp.Header.ContentType()), "application/pdf"))
		qt.Check(t, qt.Equals(string(resp.Header.Peek("Content-Disposition")), `attachment; filename="contract.pdf"`))
		qt.Check(t, qt.Equals(string(resp.Header.Peek("X-Content-Type-Options")), "nosniff"))
		fasthttp.ReleaseResponse(resp)

		qt.Check(t, qt.DeepEquals(store.doer.streamDeadlines, []bool{true}), qt.Commentf("the store is read under a deadline"))
		qt.Check(t, qt.Equals(store.doer.lastURL, "http://document:8080/api/v1/documents/doc-1/content"))
		qt.Check(t, qt.Equals(int(store.closed.Load()), 1), qt.Commentf("%d bytes: the body was closed", size))
	}
}

// A body that ends early, or runs long, never ends as a short success: the
// receiver's read fails, and the body is closed.
func TestDownloadOfABodyThatIsNotTheDeclaredLengthFailsTheRead(t *testing.T) {
	for _, size := range []int64{100, 100 << 10, 16777217} {
		for _, c := range []struct {
			name string
			body func() io.Reader
		}{
			{"one byte short", func() io.Reader { return pattern(size - 1) }},
			{"half", func() io.Reader { return pattern(size / 2) }},
			{"one byte long", func() io.Reader { return pattern(size + 1) }},
			{"far too long", func() io.Reader { return pattern(size + 70000) }},
			// The extra byte arrives on its own, after the declared length has been
			// handed on whole: the copy must not have released the last of it.
			{"one byte after the length", func() io.Reader { return io.MultiReader(pattern(size), pattern(1)) }},
		} {
			t.Run(strconv.FormatInt(size, 10)+" "+c.name, func(t *testing.T) {
				store := serves(c.body, strconv.FormatInt(size, 10))
				ta := downloadApp(t, store.doer)

				resp, err := get(ta)
				if size <= copyChunk {
					// A small body that is already known to be wrong is refused before
					// the first byte, with a status and no document.
					qt.Assert(t, qt.IsNil(err))
					qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusBadGateway))
					qt.Check(t, qt.Equals(len(resp.Header.Peek("Content-Disposition")), 0))
					fasthttp.ReleaseResponse(resp)
				} else {
					// A larger one is already on its way: the receiver's read fails.
					if err == nil {
						fasthttp.ReleaseResponse(resp)
					}
					qt.Check(t, qt.IsNotNil(err), qt.Commentf("the receiver's read must fail"))
				}
				qt.Check(t, qt.IsTrue(len(store.doer.streamDeadlines) >= 1))
				qt.Check(t, qt.Equals(int(store.closed.Load()), len(store.doer.streamDeadlines)), qt.Commentf("every body was closed"))
			})
		}
	}
}

// A body longer than a piece that fails after its first piece fails the receiver's
// read; it is never a 200 with a clean end.
func TestDownloadOfALargeShortBodyFailsTheReadNotTheStatus(t *testing.T) {
	const size = 5 * copyChunk
	store := serves(func() io.Reader { return pattern(size - 1) }, strconv.Itoa(size))
	ta := downloadApp(t, store.doer)

	resp, err := get(ta)
	if err == nil {
		defer fasthttp.ReleaseResponse(resp)
	}
	qt.Check(t, qt.IsNotNil(err), qt.Commentf("the receiver's read must fail"))
}

// A store that declares no length, or one that is not a length, is refused before the
// first byte, as a failure of the hop.
func TestDownloadWithoutADeclaredLengthIsRefusedBeforeTheFirstByte(t *testing.T) {
	for _, declared := range []string{"", "abc", "-1", "99999999999"} {
		store := serves(func() io.Reader { return pattern(10) }, declared)
		ta := downloadApp(t, store.doer)

		resp, err := get(ta)
		qt.Assert(t, qt.IsNil(err), qt.Commentf("declared %q", declared))
		qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusBadGateway), qt.Commentf("declared %q", declared))
		qt.Check(t, qt.Equals(len(resp.Header.Peek("Content-Disposition")), 0))
		fasthttp.ReleaseResponse(resp)
		qt.Check(t, qt.Equals(int(store.closed.Load()), 1), qt.Commentf("declared %q: the body was closed", declared))
	}
}

// A refusal from the store is relayed under its own status, as before, with its body
// closed.
func TestDownloadRefusalFromTheStoreIsRelayed(t *testing.T) {
	var closed atomic.Int32
	doer := &stubDoer{stream: func(context.Context) (*authclient.StreamResponse, error) {
		return &authclient.StreamResponse{
			StatusCode: fasthttp.StatusNotFound, Header: http.Header{},
			Body: trackedBody{Reader: strings.NewReader(`{"code":"err:document:notFound","status":404}`), closed: &closed},
		}, nil
	}}
	ta := downloadApp(t, doer)

	resp, err := get(ta)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusNotFound))
	fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(int(closed.Load()), 1))
}
