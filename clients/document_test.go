package clients

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gmb-lib/go-authbyte/authclient"
	"github.com/go-quicktest/qt"
)

// stubDoer records the last on-behalf call and returns a canned response.
type stubDoer struct {
	resp *authclient.BackgroundResponse
	err  error
	// stream is the answer to a streamed call; streamDeadline and streamHeader are what
	// the call carried.
	stream         *authclient.StreamResponse
	streamDeadline bool
	streamHeader   http.Header

	lastSub      string
	lastToken    string
	lastAudience string
	lastScope    string
	lastMethod   string
	lastURL      string
	lastBody     []byte
	lastTimeout  time.Duration
}

func (s *stubDoer) DoServiceOnBehalf(_ context.Context, audience, scope, subjectSub, subjectToken, method, fullURL string, _ http.Header, body []byte) (*authclient.BackgroundResponse, error) {
	s.lastAudience, s.lastScope = audience, scope
	s.lastSub, s.lastToken = subjectSub, subjectToken
	s.lastMethod, s.lastURL = method, fullURL
	s.lastBody = body

	return s.resp, s.err
}

func (s *stubDoer) DoServiceOnBehalfStream(ctx context.Context, audience, scope, subjectSub, subjectToken, method, fullURL string, hdr http.Header, body []byte) (*authclient.StreamResponse, error) {
	_, s.streamDeadline = ctx.Deadline()
	s.streamHeader = hdr
	s.lastAudience, s.lastScope = audience, scope
	s.lastSub, s.lastToken = subjectSub, subjectToken
	s.lastMethod, s.lastURL = method, fullURL
	s.lastBody = body

	return s.stream, s.err
}

func (s *stubDoer) DoServiceOnBehalfWithTimeout(ctx context.Context, timeout time.Duration, audience, scope, subjectSub, subjectToken, method, fullURL string, hdr http.Header, body []byte) (*authclient.BackgroundResponse, error) {
	s.lastTimeout = timeout

	return s.DoServiceOnBehalf(ctx, audience, scope, subjectSub, subjectToken, method, fullURL, hdr, body)
}

func TestMetadataOnBehalf(t *testing.T) {
	d := &stubDoer{resp: &authclient.BackgroundResponse{
		StatusCode: 200,
		Body:       []byte(`{"id":"doc-1","filename":"f.pdf","mime":"application/pdf","contentHash":"abc","size":3,"preservationClass":"none"}`),
	}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	meta, err := docs.Metadata(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "doc-1")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(meta.ID, "doc-1"))
	qt.Assert(t, qt.Equals(meta.ContentHash, "abc"))
	// The call went out on behalf of the user, read scope, at the document audience.
	qt.Assert(t, qt.Equals(d.lastSub, "user-1"))
	qt.Assert(t, qt.Equals(d.lastToken, "tok"))
	qt.Assert(t, qt.Equals(d.lastAudience, "svc:document"))
	qt.Assert(t, qt.Equals(d.lastScope, scopeDocRead))
	qt.Assert(t, qt.Equals(d.lastMethod, http.MethodGet))
	qt.Assert(t, qt.Equals(d.lastURL, "http://document:8080/api/v1/documents/doc-1"))
}

func TestUploadOnBehalfWriteScope(t *testing.T) {
	d := &stubDoer{resp: &authclient.BackgroundResponse{
		StatusCode: 201,
		Body:       []byte(`{"id":"doc-2","contentHash":"h","mime":"text/plain","size":5,"preservationClass":"none"}`),
	}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	meta, err := docs.Upload(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "multipart/form-data; boundary=x", []byte("body"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(meta.ID, "doc-2"))
	qt.Assert(t, qt.Equals(d.lastScope, scopeDocWrite))
	qt.Assert(t, qt.Equals(d.lastMethod, http.MethodPost))
}

func TestContentRelaysBytes(t *testing.T) {
	d := &stubDoer{resp: &authclient.BackgroundResponse{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"application/pdf"}},
		Body:       []byte("PDFBYTES"),
	}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	resp, err := docs.Content(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "doc-1")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(string(resp.Body), "PDFBYTES"))
	qt.Assert(t, qt.Equals(resp.Header.Get("Content-Type"), "application/pdf"))
}

// TestContentStreamHandsTheBodyOverUnread proves the streamed read answers the body
// unread, on the person's behalf, with the read scope, asking for the bytes as stored.
func TestContentStreamHandsTheBodyOverUnread(t *testing.T) {
	body := &closeCounter{Reader: strings.NewReader("PDFBYTES")}
	d := &stubDoer{stream: &authclient.StreamResponse{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"application/pdf"}, "Content-Length": {"8"}},
		Body:       body,
	}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	res, err := docs.ContentStream(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "doc-1")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.Header.Get("Content-Type"), "application/pdf"))
	qt.Check(t, qt.Equals(body.n, 0), qt.Commentf("the body is the caller's, still open"))
	got, err := io.ReadAll(res.Body)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(got), "PDFBYTES"))
	qt.Check(t, qt.Equals(d.lastSub, "user-1"))
	qt.Check(t, qt.Equals(d.lastToken, "tok"))
	qt.Check(t, qt.Equals(d.lastScope, scopeDocRead))
	qt.Check(t, qt.Equals(d.lastMethod, http.MethodGet))
	qt.Check(t, qt.Equals(d.lastURL, "http://document:8080/api/v1/documents/doc-1/content"))
	qt.Check(t, qt.Equals(d.streamHeader.Get("Accept-Encoding"), "identity"))
}

// TestExtractObjectStreamAsksForTheReviewPurposeAndHandsTheBodyOver proves the streamed
// extraction names the inner file (escaped), declares the review purpose, reads under the
// read scope and answers the body unread; a refusal is the service's own answer.
func TestExtractObjectStreamAsksForTheReviewPurposeAndHandsTheBodyOver(t *testing.T) {
	body := &closeCounter{Reader: strings.NewReader("INNER")}
	d := &stubDoer{stream: &authclient.StreamResponse{StatusCode: 200, Header: http.Header{"Content-Length": {"5"}}, Body: body}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	res, err := docs.ExtractObjectStream(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "cont-1", "a b.pdf")
	qt.Assert(t, qt.IsNil(err))
	got, err := io.ReadAll(res.Body)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(got), "INNER"))
	qt.Check(t, qt.Equals(body.n, 0), qt.Commentf("the body is the caller's, still open"))
	qt.Check(t, qt.Equals(d.lastURL, "http://document:8080/api/v1/documents/cont-1/data-objects/a%20b.pdf?conduit=review"))
	qt.Check(t, qt.Equals(d.lastScope, scopeDocRead))
	qt.Check(t, qt.Equals(d.streamHeader.Get("Accept-Encoding"), "identity"))

	refused := &closeCounter{Reader: strings.NewReader(`{"code":"err:document:notFound"}`)}
	d2 := &stubDoer{stream: &authclient.StreamResponse{StatusCode: 404, Header: http.Header{}, Body: refused}}
	_, err = NewDocuments(d2, "http://document:8080", "svc:document").ExtractObjectStream(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "cont-1", "x")
	var he *HTTPError
	qt.Assert(t, qt.IsTrue(errors.As(err, &he)))
	qt.Check(t, qt.Equals(he.StatusCode, 404))
	qt.Check(t, qt.Equals(refused.n, 1))
}

// TestContentStreamRefusalIsTheServicesOwnAnswer proves a non-2xx streamed answer is an
// *HTTPError with the refusal's body, as the buffered read returns, and its body closed.
func TestContentStreamRefusalIsTheServicesOwnAnswer(t *testing.T) {
	body := &closeCounter{Reader: strings.NewReader(`{"code":"err:document:notFound"}`)}
	d := &stubDoer{stream: &authclient.StreamResponse{StatusCode: 404, Header: http.Header{}, Body: body}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	res, err := docs.ContentStream(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "doc-1")
	qt.Assert(t, qt.IsNil(res))
	var he *HTTPError
	qt.Assert(t, qt.IsTrue(errors.As(err, &he)))
	qt.Check(t, qt.Equals(he.StatusCode, 404))
	qt.Check(t, qt.Equals(he.Body, `{"code":"err:document:notFound"}`))
	qt.Check(t, qt.Equals(body.n, 1), qt.Commentf("the refusal's body was closed"))
}

// TestContentStreamRefusalIsReadToALimit proves a refusal is never read whole: a
// refusal over the limit still answers its status, with none of its words.
func TestContentStreamRefusalIsReadToALimit(t *testing.T) {
	body := &closeCounter{Reader: io.LimitReader(zeroReader{}, 10<<20)}
	d := &stubDoer{stream: &authclient.StreamResponse{StatusCode: 403, Header: http.Header{}, Body: body}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	_, err := docs.ContentStream(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "doc-1")
	var he *HTTPError
	qt.Assert(t, qt.IsTrue(errors.As(err, &he)))
	qt.Check(t, qt.Equals(he.StatusCode, 403))
	qt.Check(t, qt.Equals(he.Body, ""))
	qt.Check(t, qt.Equals(body.n, 1))
}

// TestContentStreamFailsClosedWithoutToken proves a streamed call with no subject
// token never reaches the doer.
func TestContentStreamFailsClosedWithoutToken(t *testing.T) {
	d := &stubDoer{stream: &authclient.StreamResponse{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	_, err := docs.ContentStream(context.Background(), OnBehalf{Sub: "user-1"}, "doc-1")
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.Equals(d.lastURL, ""), qt.Commentf("the doer was never called"))
}

// TestContentStreamTransportFailureIsNotAnHTTPError proves a call that got no answer
// is not an answer.
func TestContentStreamTransportFailureIsNotAnHTTPError(t *testing.T) {
	d := &stubDoer{err: errors.New("dial tcp: connection refused")}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	_, err := docs.ContentStream(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "doc-1")
	qt.Assert(t, qt.IsNotNil(err))
	var he *HTTPError
	qt.Check(t, qt.IsFalse(errors.As(err, &he)))
}

type closeCounter struct {
	io.Reader
	n int
}

func (c *closeCounter) Close() error { c.n++; return nil }

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestUpstreamErrorMappedToHTTPError(t *testing.T) {
	d := &stubDoer{resp: &authclient.BackgroundResponse{StatusCode: 404, Body: []byte("nope")}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	_, err := docs.Metadata(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, "missing")
	var he *HTTPError
	qt.Assert(t, qt.IsTrue(err != nil))
	qt.Assert(t, qt.IsTrue(errors.As(err, &he)))
	qt.Assert(t, qt.Equals(he.StatusCode, 404))
}

// TestFailsClosedWithoutToken proves a call with no subject token never reaches
// the doer (it cannot fall back to this service's own identity).
func TestFailsClosedWithoutToken(t *testing.T) {
	d := &stubDoer{resp: &authclient.BackgroundResponse{StatusCode: 200}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	_, err := docs.Metadata(context.Background(), OnBehalf{Sub: "user-1", Token: ""}, "doc-1")
	qt.Assert(t, qt.IsTrue(err != nil))
	qt.Assert(t, qt.Equals(d.lastMethod, "")) // doer never called
}

func TestBundleOnBehalf(t *testing.T) {
	d := &stubDoer{resp: &authclient.BackgroundResponse{
		StatusCode: 201,
		Body:       []byte(`{"id":"bundle-1","filename":"a.asice","mime":"application/vnd.etsi.asic-e+zip","contentHash":"xyz","size":9}`),
	}}
	docs := NewDocuments(d, "http://document:8080", "svc:document")

	meta, err := docs.Bundle(context.Background(), OnBehalf{Sub: "user-1", Token: "tok"}, []string{"d1", "d2", "d3"})
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(meta.ID, "bundle-1"))
	// Write scope, POST to the bundle route, sender order preserved verbatim.
	qt.Assert(t, qt.Equals(d.lastScope, scopeDocWrite))
	qt.Assert(t, qt.Equals(d.lastMethod, http.MethodPost))
	qt.Assert(t, qt.Equals(d.lastURL, "http://document:8080/api/v1/documents/bundle"))
	qt.Assert(t, qt.Equals(string(d.lastBody), `{"sourceIds":["d1","d2","d3"]}`))
}
