package routes

import (
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A body sent packed would be counted as it arrives and held as it unpacks, so
// the routes that read a form take a body only as it is.

func packed(t *testing.T, body []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, err := w.Write(body)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(w.Close()))

	return out.Bytes()
}

// encodings are header lines and whether a body sent under them is read.
var encodings = []struct {
	headers string
	packed  bool
	read    bool
}{
	{"", false, true},
	{"Content-Encoding: identity\r\n", false, true},
	{"Content-Encoding: Identity\r\n", false, true},
	{"Content-Encoding: gzip\r\n", true, false},
	{"Content-Encoding: GZip\r\n", true, false},
	{"Content-Encoding: br\r\n", false, false},
	{"Content-Encoding: deflate\r\n", false, false},
	{"Content-Encoding: zstd\r\n", false, false},
	{"Content-Encoding: identity, gzip\r\n", true, false},
	{"Content-Encoding: identity\r\nContent-Encoding: gzip\r\n", true, false},
}

// send posts body to path over a connection of its own with the header lines.
func send(t *testing.T, addr, path, headers string, body []byte) answered {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	qt.Assert(t, qt.IsNil(err))
	defer func() { _ = conn.Close() }()
	qt.Assert(t, qt.IsNil(conn.SetDeadline(time.Now().Add(20*time.Second))))

	head := "POST " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\n" + headers +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	_, err = io.Copy(conn, io.MultiReader(strings.NewReader(head), bytes.NewReader(body)))
	qt.Assert(t, qt.IsNil(err), qt.Commentf("the server stopped taking the upload"))

	return answerOn(t, conn)
}

func TestVerifyTakesNoPackedBody(t *testing.T) {
	signer := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
	_, addr := verifyEdge(t, signer)
	contentType, body := signedUpload(t)

	for i, c := range encodings {
		sent := body
		if c.packed {
			sent = packed(t, body)
		}
		before := signer.calls
		got := send(t, addr, "/api/portal/v1/verify",
			"Content-Type: "+contentType+"\r\nX-Forwarded-For: "+client(i+1)+"\r\n"+c.headers, sent)
		if c.read {
			qt.Check(t, qt.Equals(got.status, fasthttp.StatusOK), qt.Commentf("%q: %s", c.headers, got.body))

			continue
		}
		qt.Check(t, qt.Equals(got.status, fasthttp.StatusUnsupportedMediaType), qt.Commentf("%q: %s", c.headers, got.body))
		qt.Check(t, qt.StringContains(got.body, "err:verify:encodedBody"))
		qt.Check(t, qt.Equals(signer.calls, before))
	}
}

func TestUploadDocumentTakesNoPackedBody(t *testing.T) {
	addr, doer := startOnARealListener(t, 30*time.Second)
	body, contentType := buildMultipart(t, "a.pdf", []byte("bytes"), nil)

	for _, c := range encodings {
		sent := body
		if c.packed {
			sent = packed(t, body)
		}
		before := len(doer.taken())
		got := send(t, addr, documentsPath,
			"Content-Type: "+contentType+"\r\nCookie: portal_session="+uploadSID+"\r\n"+c.headers, sent)
		if c.read {
			qt.Check(t, qt.Equals(got.status, fasthttp.StatusCreated), qt.Commentf("%q: %s", c.headers, got.body))

			continue
		}
		qt.Check(t, qt.Equals(got.status, fasthttp.StatusUnsupportedMediaType), qt.Commentf("%q: %s", c.headers, got.body))
		qt.Check(t, qt.StringContains(got.body, "err:files:encodedBody"))
		qt.Check(t, qt.Equals(len(doer.taken()), before))
	}
}

// A check waits well over a few seconds for a place: many at once are answered
// in turn rather than refused.
func TestVerifyWaitsTenSecondsAndMoreForAPlace(t *testing.T) {
	signer := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
	app, r := onePlace(t, signer)
	r.checkWait = verifyCheckWait
	contentType, body := signedUpload(t)

	r.verifyPlaces <- struct{}{}
	time.AfterFunc(11*time.Second, func() { <-r.verifyPlaces })
	got := checkFrom(app, "198.51.100.1", contentType, body)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusOK), qt.Commentf("%s", got.body))
}

// readSizes remembers the largest piece asked of it.
type readSizes struct {
	left, largest int
}

func (r *readSizes) Read(p []byte) (int, error) {
	r.largest = max(r.largest, len(p))
	if r.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.left)
	r.left -= n

	return n, nil
}

// A refused upload is dropped in small pieces: every sender that stalls keeps
// its piece until the read timeout.
func TestARefusedUploadIsDroppedInSmallPieces(t *testing.T) {
	src := &readSizes{left: 1 << 20}

	qt.Assert(t, qt.IsNil(discardWithin(src, 2<<20)))
	qt.Check(t, qt.Equals(src.left, 0))
	qt.Check(t, qt.Equals(src.largest, 4<<10))
}
