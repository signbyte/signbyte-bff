package routes

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"
	"github.com/signbyte/signbyte-bff/session"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-authbyte/authclient"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

const (
	uploadSID  = "paced-sid"
	uploadCSRF = "paced-csrf"
)

// The server reads the first 8 KiB of a streamed body, under its own read timeout,
// before the route is called at all, so a sender must have sent that much before the
// route's window can matter. Every test below sends firstBurst bytes at once and only
// then slows down or stops.
const firstBurst = 9 << 10

// sizeDoer is a document service that takes an upload and records how many bytes it
// was handed, under a lock because the server's goroutines call it.
type sizeDoer struct {
	*stubDoer

	mu    sync.Mutex
	sizes []int
}

func (d *sizeDoer) DoServiceOnBehalf(_ context.Context, _, _, _, _, _, _ string, _ http.Header, body []byte) (*authclient.BackgroundResponse, error) {
	d.mu.Lock()
	d.sizes = append(d.sizes, len(body))
	d.mu.Unlock()

	return &authclient.BackgroundResponse{StatusCode: fasthttp.StatusCreated, Body: []byte(
		`{"id":"doc-1","filename":"f.pdf","mime":"application/pdf","contentHash":"abc","size":1}`)}, nil
}

func (d *sizeDoer) taken() []int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return append([]int(nil), d.sizes...)
}

// scaledUploadRead sets the upload read settings the tests below use unless they say
// otherwise: a window of one second, a minimum of 1 KiB/s and a ceiling of five
// seconds.
func scaledUploadRead(t *testing.T) {
	t.Helper()

	t.Setenv("FILE_READ_STALL", "1s")
	t.Setenv("FILE_READ_MIN_RATE", "1024")
	t.Setenv("FILE_READ_TIMEOUT", "5s")
}

// startOnARealListener starts the application as the program runs it, on a TCP
// listener of its own with the request body streamed and the given read timeout for
// the server, with a signed-in person and a document service that takes uploads, and
// answers its address. The application's own test harness serves in memory, where no
// deadline of a connection can fire.
func startOnARealListener(t *testing.T, serverReadTimeout time.Duration) (string, *sizeDoer) {
	t.Helper()

	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	doer := &sizeDoer{stubDoer: &stubDoer{}}
	app.SetDocuments(clients.NewDocuments(doer, "http://document:8080", "svc:document"))
	qt.Assert(t, qt.IsNil(app.Sessions().PutSession(context.Background(), uploadSID, &session.Session{
		Subject: "user-1", AccessToken: "tok", AccessExpiry: 1 << 62, CSRF: uploadCSRF,
	})))

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	qt.Assert(t, qt.IsNil(err))

	server := &fasthttp.Server{
		NoDefaultServerHeader:        true,
		Handler:                      app.Handler,
		StreamRequestBody:            true,
		DisablePreParseMultipartForm: true,
		ReadTimeout:                  serverReadTimeout,
	}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Shutdown() })

	return ln.Addr().String(), doer
}

// slowUpload is what one raw upload came back with. The elapsed time counts from the
// moment the burst was written, which is when the slow part begins.
type slowUpload struct {
	status     int
	retryAfter string
	elapsed    time.Duration
}

// sendSlowly posts body to path over a raw connection: the headers and the first burst
// bytes at once, then perChunk bytes every pause. It reads the answer while it sends;
// a sender that is cut stops sending. The status is zero when the connection ended
// with no answer.
func sendSlowly(t *testing.T, addr, path, contentType string, body []byte, burst, perChunk int, pause time.Duration) slowUpload {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	qt.Assert(t, qt.IsNil(err))
	defer func() { _ = conn.Close() }()

	head := "POST " + path + " HTTP/1.1\r\n" +
		"Host: 127.0.0.1\r\n" +
		"Cookie: portal_session=" + uploadSID + "\r\n" +
		csrfHeader + ": " + uploadCSRF + "\r\n" +
		"Content-Type: " + contentType + "\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"

	burst = min(burst, len(body))
	var slowStart atomic.Int64
	slowStart.Store(time.Now().UnixNano())
	since := func() time.Duration { return time.Since(time.Unix(0, slowStart.Load())) }

	answered := make(chan slowUpload, 1)
	go func() {
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			answered <- slowUpload{elapsed: since()}

			return
		}
		_ = resp.Body.Close()
		answered <- slowUpload{status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After"), elapsed: since()}
	}()

	go func() {
		if _, err := conn.Write(append([]byte(head), body[:burst]...)); err != nil {
			return
		}
		slowStart.Store(time.Now().UnixNano())
		for sent := burst; sent < len(body); sent += perChunk {
			if _, err := conn.Write(body[sent:min(sent+perChunk, len(body))]); err != nil {
				return
			}
			time.Sleep(pause)
		}
	}()

	select {
	case got := <-answered:
		return got
	case <-time.After(20 * time.Second):
		t.Fatal("the edge gave no answer and did not close the connection")

		return slowUpload{}
	}
}

const documentsPath = "/api/portal/v1/documents"

// A sender just above the minimum rate arrives whole: about 4 KiB/s against a
// minimum of 1 KiB/s over a window of one second, for longer than one window.
func TestUploadDocumentAboveTheMinimumRateArrivesWhole(t *testing.T) {
	scaledUploadRead(t)
	addr, doer := startOnARealListener(t, 30*time.Second)

	body, contentType := buildMultipart(t, "slow.pdf", bytes.Repeat([]byte("a"), 24*1024), nil)
	got := sendSlowly(t, addr, documentsPath, contentType, body, firstBurst, 400, 100*time.Millisecond)

	qt.Check(t, qt.Equals(got.status, fasthttp.StatusCreated))
	qt.Check(t, qt.Equals(len(doer.taken()), 1))
	qt.Check(t, qt.IsTrue(got.elapsed > 2*time.Second), qt.Commentf("the slow part took %s: it must outlast one window", got.elapsed))
}

// A sender below the minimum rate is cut at the end of its window, counted from when
// the slow part begins, and refused as a body that cannot be read; nothing reaches
// the document service.
func TestUploadDocumentBelowTheMinimumRateIsCutAtItsWindow(t *testing.T) {
	scaledUploadRead(t)
	addr, doer := startOnARealListener(t, 30*time.Second)

	body, contentType := buildMultipart(t, "slow.pdf", bytes.Repeat([]byte("a"), 24*1024), nil)
	got := sendSlowly(t, addr, documentsPath, contentType, body, firstBurst, 20, 100*time.Millisecond)

	qt.Check(t, qt.Equals(got.status, fasthttp.StatusBadRequest))
	qt.Check(t, qt.IsTrue(got.elapsed >= 700*time.Millisecond && got.elapsed < 3*time.Second),
		qt.Commentf("cut %s after the slow part began, want about the one-second window", got.elapsed))
	qt.Check(t, qt.Equals(len(doer.taken()), 0))
}

// A sender that stops after its first burst is cut at the end of its window.
func TestUploadDocumentThatStopsIsCutAtItsWindow(t *testing.T) {
	scaledUploadRead(t)
	addr, doer := startOnARealListener(t, 30*time.Second)

	body, contentType := buildMultipart(t, "stalled.pdf", bytes.Repeat([]byte("a"), 24*1024), nil)
	got := sendSlowly(t, addr, documentsPath, contentType, body, firstBurst, 500, 20*time.Second)

	qt.Check(t, qt.Equals(got.status, fasthttp.StatusBadRequest))
	qt.Check(t, qt.IsTrue(got.elapsed >= 700*time.Millisecond && got.elapsed < 3*time.Second),
		qt.Commentf("cut %s after the sender stopped", got.elapsed))
	qt.Check(t, qt.Equals(len(doer.taken()), 0))
}

// A sender that stalls within the first 8 KiB never reaches the route: the server's
// own read timeout cuts it. That is the server's limit, not the window of the upload
// read, and it is what keeps every request's start short.
func TestUploadDocumentSenderThatStallsBeforeTheRouteIsCalledIsCutByTheServersReadTimeout(t *testing.T) {
	scaledUploadRead(t)
	addr, doer := startOnARealListener(t, 2*time.Second)

	body, contentType := buildMultipart(t, "stalled.pdf", bytes.Repeat([]byte("a"), 24*1024), nil)
	got := sendSlowly(t, addr, documentsPath, contentType, body, 2<<10, 500, 20*time.Second)

	qt.Check(t, qt.IsTrue(got.status == 0 || got.status == fasthttp.StatusRequestTimeout), qt.Commentf("status %d", got.status))
	qt.Check(t, qt.IsTrue(got.elapsed >= 1400*time.Millisecond && got.elapsed < 5*time.Second),
		qt.Commentf("cut %s after the sender stopped, want about the server's two seconds", got.elapsed))
	qt.Check(t, qt.Equals(len(doer.taken()), 0))
}

// A sender that keeps above the minimum rate is still cut at the ceiling, counted
// from the start of the request.
func TestUploadDocumentAboveTheMinimumRateIsCutAtTheCeiling(t *testing.T) {
	scaledUploadRead(t)
	addr, doer := startOnARealListener(t, 30*time.Second)

	// 40 KiB at about 4 KiB/s needs about 8 s after the burst; the ceiling is 5 s.
	body, contentType := buildMultipart(t, "long.pdf", bytes.Repeat([]byte("a"), 40*1024), nil)
	got := sendSlowly(t, addr, documentsPath, contentType, body, firstBurst, 400, 100*time.Millisecond)

	qt.Check(t, qt.Equals(got.status, fasthttp.StatusBadRequest))
	qt.Check(t, qt.IsTrue(got.elapsed >= 3500*time.Millisecond && got.elapsed < 7*time.Second),
		qt.Commentf("cut %s after the slow part began, want about the five-second ceiling", got.elapsed))
	qt.Check(t, qt.Equals(len(doer.taken()), 0))
}

// A document of 20 MiB arrives whole from a sender above the minimum rate (about
// 5 MiB/s against a minimum of 1 MiB/s over a window of one second), so the read goes
// on through many windows. The rates are the scaled-down stand-in for 300 KiB/s
// against the defaults, which would take minutes.
func TestUploadDocumentOf20MiBArrivesWholeThroughManyWindows(t *testing.T) {
	t.Setenv("FILE_READ_STALL", "1s")
	t.Setenv("FILE_READ_MIN_RATE", strconv.Itoa(1<<20))
	t.Setenv("FILE_READ_TIMEOUT", "30s")
	addr, doer := startOnARealListener(t, 30*time.Second)

	body, contentType := buildMultipart(t, "big.pdf", bytes.Repeat([]byte("a"), 20<<20), nil)
	got := sendSlowly(t, addr, documentsPath, contentType, body, firstBurst, 512<<10, 100*time.Millisecond)

	qt.Check(t, qt.Equals(got.status, fasthttp.StatusCreated))
	sizes := doer.taken()
	qt.Assert(t, qt.Equals(len(sizes), 1))
	qt.Check(t, qt.IsTrue(sizes[0] > 20<<20))
	qt.Check(t, qt.IsTrue(got.elapsed > 3*time.Second), qt.Commentf("took %s: it must outlast several windows", got.elapsed))
}

// A person's third simultaneous upload is refused 429 with Retry-After before its
// body is read, two pass, and the slots come back when they are done. The two held
// uploads have sent their first burst, so the route has been called and holds a slot
// for each.
func TestUploadDocumentThirdSimultaneousUploadIsRefused(t *testing.T) {
	scaledUploadRead(t)
	addr, doer := startOnARealListener(t, 30*time.Second)

	slow, contentType := buildMultipart(t, "slow.pdf", bytes.Repeat([]byte("a"), 24*1024), nil)
	results := make(chan slowUpload, 2)
	for range 2 {
		go func() {
			results <- sendSlowly(t, addr, documentsPath, contentType, slow, firstBurst, 400, 100*time.Millisecond)
		}()
	}
	time.Sleep(700 * time.Millisecond)

	// The third upload is about 1 MiB, sent at once: past what the server drops by
	// itself, so the answer reaches the sender only because the rest of the body is
	// read and dropped before it.
	big, bigType := buildMultipart(t, "third.pdf", bytes.Repeat([]byte("b"), 1<<20), nil)
	third := sendSlowly(t, addr, documentsPath, bigType, big, len(big), len(big), 0)
	qt.Check(t, qt.Equals(third.status, fasthttp.StatusTooManyRequests), qt.Commentf("the sender must read the refusal, not a reset"))
	qt.Check(t, qt.Equals(third.retryAfter, "5"))

	small, smallType := buildMultipart(t, "fourth.pdf", []byte("bytes"), nil)

	for range 2 {
		got := <-results
		qt.Check(t, qt.Equals(got.status, fasthttp.StatusCreated))
	}

	again := sendSlowly(t, addr, documentsPath, smallType, small, len(small), len(small), 0)
	qt.Check(t, qt.Equals(again.status, fasthttp.StatusCreated))
	qt.Check(t, qt.Equals(len(doer.taken()), 3))
}

// The slots count a person's uploads and give each back.
func TestUploadSlotsCountEachPersonApart(t *testing.T) {
	slots := newUploadSlots(2)

	qt.Check(t, qt.IsTrue(slots.acquire("a")))
	qt.Check(t, qt.IsTrue(slots.acquire("a")))
	qt.Check(t, qt.IsFalse(slots.acquire("a")))
	qt.Check(t, qt.IsTrue(slots.acquire("b")))

	slots.release("a")
	qt.Check(t, qt.Equals(slots.held("a"), 1))
	qt.Check(t, qt.IsTrue(slots.acquire("a")))
}
