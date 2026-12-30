package routes

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"
)

// What the public check holds of all clients together is bounded without any of
// them being able to hold it against the others by waiting.

// verifyEdge is the edge on a listener of its own, as the program runs it, with
// the given signing service, believing the client a proxy on this machine names,
// and limits by rate far out of the way.
func verifyEdge(t *testing.T, signer clients.ServiceDoer) (*api.App, string) {
	t.Helper()

	setDefault := func(name, value string) {
		t.Helper()
		if _, set := os.LookupEnv(name); !set {
			t.Setenv(name, value)
		}
	}
	setDefault("VERIFY_RATE_PER_MINUTE", "600")
	setDefault("VERIFY_RATE_BURST", "100")
	t.Setenv("REVERSE_PROXY_TRUSTED_IPS", "127.0.0.1")

	app := api.TestApp(t)
	app.SetVerify(clients.NewVerify(signer, "http://signer:8080", "svc:eparaksts-signer"))
	qt.Assert(t, qt.IsNil(Init(app)))

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)
	app.RouterOptions().Proxy.TrustAll = false

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	qt.Assert(t, qt.IsNil(err))
	server := &fasthttp.Server{
		NoDefaultServerHeader:        true,
		Handler:                      app.Handler,
		StreamRequestBody:            true,
		DisablePreParseMultipartForm: true,
		ReadTimeout:                  30 * time.Second,
	}
	go func() { _ = server.Serve(ln) }()
	t.Cleanup(func() { _ = server.Shutdown() })

	return app, ln.Addr().String()
}

// upload opens a connection and sends a check of client: the headers, announcing
// all of body, and the first send bytes of it.
func upload(t *testing.T, addr, client, contentType string, body []byte, send int) net.Conn {
	t.Helper()

	conn, err := net.Dial("tcp", addr)
	qt.Assert(t, qt.IsNil(err))
	t.Cleanup(func() { _ = conn.Close() })
	qt.Assert(t, qt.IsNil(conn.SetDeadline(time.Now().Add(20*time.Second))))

	head := "POST /api/portal/v1/verify HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: " + client +
		"\r\nContent-Type: " + contentType + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	_, err = conn.Write([]byte(head))
	qt.Assert(t, qt.IsNil(err))
	_, err = conn.Write(body[:send])
	qt.Assert(t, qt.IsNil(err), qt.Commentf("the server stopped taking the upload"))

	return conn
}

// answerOn reads the answer on conn.
func answerOn(t *testing.T, conn net.Conn) answered {
	t.Helper()

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	qt.Assert(t, qt.IsNil(err))
	defer func() { _ = resp.Body.Close() }()
	var body bytes.Buffer
	_, _ = body.ReadFrom(resp.Body)

	return answered{status: resp.StatusCode, retryAfter: resp.Header.Get("Retry-After"), body: body.String()}
}

// whole sends all of body and reads the answer.
func whole(t *testing.T, addr, client, contentType string, body []byte) answered {
	t.Helper()

	return answerOn(t, upload(t, addr, client, contentType, body, len(body)))
}

// signedFileOf is a multipart body with a signed PDF of size bytes.
func signedFileOf(t *testing.T, size int) (string, []byte) {
	t.Helper()
	data := signedSamplePDF()
	data = append(data, bytes.Repeat([]byte("\n"), max(0, size-len(data)))...)
	body, contentType := buildMultipart(t, "signed.pdf", data, nil)

	return contentType, body
}

func client(n int) string { return "198.51.100." + strconv.Itoa(n) }

// Four senders that announce a file, send a little of it and stop hold nothing
// an honest check needs.
func TestVerifyStalledSendersDoNotShutTheCheck(t *testing.T) {
	signer := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
	_, addr := verifyEdge(t, signer)
	contentType, body := signedFileOf(t, 1<<20)
	for n := 1; n <= 4; n++ {
		upload(t, addr, client(n), contentType, body, 9<<10)
	}
	time.Sleep(500 * time.Millisecond)

	contentType, body = signedFileOf(t, 4<<10)
	got := whole(t, addr, client(9), contentType, body)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusOK), qt.Commentf("%s", got.body))
}

// Waiting for the signing service takes no place: four checks that wait for it
// leave a fifth free to reach it.
func TestVerifyAWaitForTheSigningServiceDoesNotShutTheCheck(t *testing.T) {
	app, held := heldVerifyEdge(t)
	contentType, body := signedUpload(t)

	var running []<-chan answered
	for n := 1; n <= 5; n++ {
		running = append(running, hold(t, app, held, client(n), contentType, body))
	}

	close(held.release)
	for _, done := range running {
		got := <-done
		qt.Check(t, qt.Equals(got.status, fasthttp.StatusOK), qt.Commentf("%s", got.body))
	}
}

// smallBudget leaves room for one file of the 2 MiB limit, and not for two of
// 1.5 MiB.
func smallBudget(t *testing.T) {
	t.Helper()
	t.Setenv("VERIFY_MAX_BYTES", strconv.Itoa(2<<20))
	t.Setenv("VERIFY_UPLOAD_BYTES_TOTAL", strconv.Itoa(3<<20))
}

// The files of all clients together are held to VERIFY_UPLOAD_BYTES_TOTAL while
// their checks run; one that passes it is told to try again, and the room comes
// back when a check ends. A file of the limit fits.
func TestVerifyBytesOfAllClientsAreBounded(t *testing.T) {
	smallBudget(t)
	app, held := heldVerifyEdge(t)
	contentType, body := signedFileOf(t, 3<<19)

	first := hold(t, app, held, client(1), contentType, body)

	got := checkFrom(app, client(2), contentType, body)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", got.body))
	qt.Check(t, qt.Equals(got.retryAfter, "5"))
	qt.Check(t, qt.StringContains(got.body, "err:verify:busy"))
	qt.Check(t, qt.StringContains(got.body, "try again shortly"))
	qt.Check(t, qt.HasLen(held.entered, 0))

	close(held.release)
	qt.Check(t, qt.Equals((<-first).status, fasthttp.StatusOK))

	contentType, body = signedFileOf(t, 2<<20)
	got = checkFrom(app, client(3), contentType, body)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusOK), qt.Commentf("%s", got.body))
}

// Room is taken as the bytes arrive, not as they are announced, a sender that
// stops holds what it sent, and a cut connection gives it back.
func TestVerifyRoomIsTakenAsBytesArriveAndComesBackFromACutConnection(t *testing.T) {
	smallBudget(t)
	_, addr := verifyEdge(t, &verifyStubDoer{status: 200, body: []byte(sampleV2Report)})
	// Announced just under the 3 MiB a request may be.
	bigType, big := signedFileOf(t, 29<<20/10)
	contentType, body := signedFileOf(t, 3<<19)
	ask := func() answered { return whole(t, addr, client(9), contentType, body) }
	until := func(status int) answered {
		t.Helper()
		var got answered
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if got = ask(); got.status == status {
				break
			}
		}

		return got
	}

	little := upload(t, addr, client(1), bigType, big, 9<<10)
	time.Sleep(200 * time.Millisecond)
	got := ask()
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusOK), qt.Commentf("%s", got.body))
	qt.Assert(t, qt.IsNil(little.Close()))

	much := upload(t, addr, client(2), bigType, big, 5<<19)
	// Let the service take what was sent before another asks for room beside it.
	time.Sleep(time.Second)
	got = until(fasthttp.StatusServiceUnavailable)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", got.body))

	qt.Assert(t, qt.IsNil(much.Close()))
	got = until(fasthttp.StatusOK)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusOK), qt.Commentf("%s", got.body))
}

// Every way a check ends gives its room back: the next one, which needs more
// than would be left, is answered for what it is.
func TestVerifyEveryWayOutGivesTheRoomBack(t *testing.T) {
	smallBudget(t)
	signer := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
	app, _ := verifyEdge(t, signer)

	signedType, signed := signedFileOf(t, 17<<20/10)
	unsigned, unsignedType := buildMultipart(t, "plain.pdf", bytes.Repeat([]byte("a"), 17<<20/10), nil)
	overCap, overCapType := buildMultipart(t, "big.pdf", bytes.Repeat([]byte("a"), 5<<19), nil)
	noForm := append([]byte("--nope\r\n"), bytes.Repeat([]byte("a"), 17<<20/10)...)
	overBody := bytes.Repeat([]byte("a"), 7<<19)

	for round := range 2 {
		for i, c := range []struct {
			name        string
			contentType string
			body        []byte
			signerFails bool
			want        int
		}{
			{"no form", signedType, noForm, false, fasthttp.StatusBadRequest},
			{"not signed", unsignedType, unsigned, false, fasthttp.StatusUnprocessableEntity},
			{"over the file limit", overCapType, overCap, false, fasthttp.StatusRequestEntityTooLarge},
			{"over the request limit", signedType, overBody, false, fasthttp.StatusRequestEntityTooLarge},
			{"the signing service fails", signedType, signed, true, fasthttp.StatusBadGateway},
			{"checked", signedType, signed, false, fasthttp.StatusOK},
		} {
			signer.mu.Lock()
			signer.err = nil
			if c.signerFails {
				signer.err = errors.New("no answer")
			}
			signer.mu.Unlock()

			got := checkFrom(app, client(1+i), c.contentType, c.body)
			// The in-memory request comes from the address verifyEdge does not
			// trust, so all of these are one client, one after another.
			qt.Check(t, qt.Equals(got.status, c.want), qt.Commentf("round %d, %s: %s", round, c.name, got.body))
		}
	}
}

// The rate limit's refusal reaches a sender that is still sending, too.
func TestVerifyRateRefusalReachesASenderStillSending(t *testing.T) {
	t.Setenv("VERIFY_RATE_PER_MINUTE", "1")
	t.Setenv("VERIFY_RATE_BURST", "1")
	_, addr := verifyEdge(t, &verifyStubDoer{status: 200, body: []byte(sampleV2Report)})
	contentType, body := signedFileOf(t, 4<<10)
	qt.Assert(t, qt.Equals(whole(t, addr, client(1), contentType, body).status, fasthttp.StatusOK))

	contentType, body = signedFileOf(t, 8<<20)
	got := whole(t, addr, client(1), contentType, body)
	qt.Check(t, qt.Equals(got.status, fasthttp.StatusTooManyRequests), qt.Commentf("%s", got.body))
}
