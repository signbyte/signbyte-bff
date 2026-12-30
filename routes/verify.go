package routes

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"

	asice "github.com/gmb-lib/go-asice"
	docgate "github.com/gmb-lib/go-docgate"
	"github.com/gmb-lib/go-platform-kit/correlation"
	pkerrors "github.com/gmb-lib/go-platform-kit/errors"
	answer "github.com/gmb-lib/go-validation-answer/v2"

	"github.com/signbyte/signbyte-bff/audit"
)

// verifyFileTooLarge answers the verify route's own too-large problem, for a
// file over the cap and for a request the body limit refused.
func verifyFileTooLarge(ctx *azugo.Context) {
	ctx.Error(pkerrors.NewProblem("err:verify:fileTooLarge",
		pkerrors.WithStatus(fasthttp.StatusRequestEntityTooLarge),
		pkerrors.WithTitle("File too large"),
		pkerrors.WithPublicDetail("the file exceeds the size limit")))
}

// verifyBusyRetryAfter is what a person refused because the check is full is told
// to wait, in seconds, before asking again.
const verifyBusyRetryAfter = 5

// verifyBusy is the answer when the service holds or computes as much of the
// public check as it may.
func verifyBusy() error {
	return &busyProblem{
		Problem: pkerrors.NewProblem("err:verify:busy",
			pkerrors.WithStatus(fasthttp.StatusServiceUnavailable),
			pkerrors.WithTitle("Too busy to check now"),
			pkerrors.WithPublicDetail("the service is checking as much as it can — try again shortly")),
		retryAfter: verifyBusyRetryAfter,
	}
}

// verifyDocument — POST /api/portal/v1/verify (multipart: file). PUBLIC — the
// one anonymous endpoint besides login: anyone may check a signed document
// without an account. The flow is a stateless proxy: the file is admission-
// checked (only a signed PDF / ASiC-E goes anywhere), forwarded to the signing
// service under this service's own identity, and the provider's report is
// normalized into the shared validation answer. The bytes are never parsed
// beyond the admission check, never persisted, and never logged here; abuse is
// contained by the per-IP rate limit + concurrency gate + the size cap, and
// every request leaves a purpose-scoped evidence event (fail-open — evidence
// must never block a legitimate verification).
func (r *router) verifyDocument(ctx *azugo.Context) {
	if r.Verify() == nil {
		ctx.Error(pkerrors.NewProblem("err:verify:unavailable",
			pkerrors.WithStatus(fasthttp.StatusServiceUnavailable),
			pkerrors.WithDetail("verify not configured")))
		return
	}

	if refuseEncodedBody(ctx, "err:verify:encodedBody") {
		return
	}

	ip := verifyClientIP(ctx)
	client := verifyClientKey(ctx)
	if !r.verifyGate.acquire(client) {
		ctx.Error(pkerrors.NewProblem("err:verify:tooManyRequests",
			pkerrors.WithStatus(fasthttp.StatusTooManyRequests),
			pkerrors.WithTitle("Too many requests"),
			pkerrors.WithPublicDetail("another verification is already running for this address — wait for it to finish")))
		return
	}
	defer r.verifyGate.release(client)

	// Hold the whole request to the file cap plus the multipart framing, before
	// the form is first read; the framework answers 413 over it.
	limit := int(r.Config().VerifyMaxBytes + multipartOverheadBytes)
	ctx.SetMaxBodySize(limit)

	// What all clients together may have held is charged as this body arrives, and
	// given back however the request ends.
	held, err := r.readVerifyBody(ctx, limit)
	defer r.verifyBytes.give(held)
	if err != nil {
		var tooLarge azugo.RequestEntityTooLargeError
		switch {
		case errors.Is(err, errVerifyNoRoom):
			ctx.Error(verifyBusy())
		case errors.As(err, &tooLarge):
			closeAfter(ctx)
			verifyFileTooLarge(ctx)
		default:
			closeAfter(ctx)
			ctx.Error(azugo.BadRequestError{Description: "unable to read request body", Err: err})
		}
		return
	}

	files, err := ctx.Form.Files("file")
	if err != nil {
		var tooLarge azugo.RequestEntityTooLargeError
		if errors.As(err, &tooLarge) {
			verifyFileTooLarge(ctx)
			return
		}
		ctx.Error(err)
		return
	}
	if len(files) != 1 {
		ctx.Error(pkerrors.NewProblem("err:verify:invalidRequest",
			pkerrors.WithStatus(fasthttp.StatusBadRequest),
			pkerrors.WithPublicDetail("multipart/form-data with exactly one 'file' part is required")))
		return
	}
	fh := files[0]

	maxBytes := r.Config().VerifyMaxBytes
	if fh.Size > maxBytes {
		verifyFileTooLarge(ctx)
		return
	}

	f, err := fh.Open()
	if err != nil {
		ctx.Error(pkerrors.NewProblem("err:verify:invalidRequest",
			pkerrors.WithStatus(fasthttp.StatusBadRequest),
			pkerrors.WithDetail(err.Error())))
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	_ = f.Close()
	if err != nil {
		ctx.Error(pkerrors.NewProblem("err:verify:invalidRequest",
			pkerrors.WithStatus(fasthttp.StatusBadRequest),
			pkerrors.WithDetail(err.Error())))
		return
	}
	if int64(len(data)) > maxBytes {
		ctx.Error(pkerrors.NewProblem("err:verify:fileTooLarge",
			pkerrors.WithStatus(fasthttp.StatusRequestEntityTooLarge),
			pkerrors.WithTitle("File too large"),
			pkerrors.WithPublicDetail("the file exceeds the size limit")))
		return
	}

	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])

	// The document gate: only a signed PDF or a signed, well-formed ASiC-E is
	// forwarded — everything else is rejected here with a typed reason, so
	// garbage never consumes provider quota.
	if !r.verifyPlaces.do(ctx, r.checkWait, func() {
		_, err = docgate.Check(docgate.ModeVerify, fh.Filename, data,
			docgate.WithMaxBytes(maxBytes), docgate.WithContainerLimits(verifyContainerLimits))
	}) {
		ctx.Error(verifyBusy())
		return
	}
	if err != nil {
		r.recordVerify(ctx, ip, fh.Size, sha, "rejected", "")
		switch {
		case errors.Is(err, docgate.ErrTooLarge):
			// The file's own size passed above, so this is about what is inside
			// the container.
			ctx.Error(pkerrors.NewProblem("err:verify:fileTooLarge",
				pkerrors.WithStatus(fasthttp.StatusRequestEntityTooLarge),
				pkerrors.WithTitle("File too large"),
				pkerrors.WithPublicDetail("the container holds more than this check reads")))
		case errors.Is(err, docgate.ErrNoSignature):
			ctx.Error(pkerrors.NewProblem("err:verify:notSigned",
				pkerrors.WithStatus(fasthttp.StatusUnprocessableEntity),
				pkerrors.WithTitle("Document is not signed"),
				pkerrors.WithPublicDetail("the document carries no signature to validate")))
		case errors.Is(err, docgate.ErrUnsupportedType):
			ctx.Error(pkerrors.NewProblem("err:verify:unsupportedType",
				pkerrors.WithStatus(fasthttp.StatusUnprocessableEntity),
				pkerrors.WithTitle("Unsupported file type"),
				pkerrors.WithPublicDetail("only a signed PDF or ASiC-E container (.pdf, .asice, .edoc, .sce) can be verified")))
		default:
			ctx.Error(pkerrors.NewProblem("err:verify:malformed",
				pkerrors.WithStatus(fasthttp.StatusUnprocessableEntity),
				pkerrors.WithTitle("Malformed document"),
				pkerrors.WithDetail(err.Error()),
				pkerrors.WithPublicDetail("the file is not a well-formed signed document")))
		}
		return
	}

	res, err := r.Verify().Validate(ctx, fh.Filename, data)
	if err != nil {
		ctx.Log().Warn("verify upstream call failed", zap.Error(err))
		r.recordVerify(ctx, ip, fh.Size, sha, "error", "")
		ctx.Error(pkerrors.NewProblem("err:upstream:unavailable",
			pkerrors.WithStatus(fasthttp.StatusBadGateway)))
		return
	}

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		r.recordVerify(ctx, ip, fh.Size, sha, "upstream-rejected", res.SessionID)
		// The signing service answers problem+json for its own rejections;
		// relay those. A provider-native error body (not a problem) becomes a
		// typed answer: a semantic 4xx means "the provider cannot validate
		// this document", anything else is an upstream failure.
		if down, ok := pkerrors.ParseProblem(res.Report); ok {
			outer := res.StatusCode
			if outer >= fasthttp.StatusInternalServerError {
				outer = fasthttp.StatusBadGateway
			}
			ctx.Error(pkerrors.Relay(down, r.AppName, outer))
			return
		}
		if res.StatusCode >= 400 && res.StatusCode < 500 {
			ctx.Error(pkerrors.NewProblem("err:verify:notValidatable",
				pkerrors.WithStatus(fasthttp.StatusUnprocessableEntity),
				pkerrors.WithTitle("Document cannot be validated"),
				pkerrors.WithPublicDetail("the validation provider could not process this document")))
			return
		}
		ctx.Error(pkerrors.NewProblem("err:upstream:unavailable",
			pkerrors.WithStatus(fasthttp.StatusBadGateway)))
		return
	}

	v, err := answer.NormalizeReport(res.Report)
	if err != nil {
		ctx.Log().Warn("verify report unreadable", zap.Error(err))
		r.recordVerify(ctx, ip, fh.Size, sha, "unreadable-report", res.SessionID)
		ctx.Error(pkerrors.NewProblem("err:upstream:unexpectedResponse",
			pkerrors.WithStatus(fasthttp.StatusBadGateway),
			pkerrors.WithDetail("the validation report could not be read")))
		return
	}
	// A verify answer is always fresh — stamp the moment it ran (validation is
	// time-anchored; the answer is rendered "as of" this moment).
	v.ValidatedAt = time.Now().UTC().Format(time.RFC3339)

	r.recordVerify(ctx, ip, fh.Size, sha, v.Verdict, res.SessionID)
	// Without the list the answer would read as "all signed", so it is read or the
	// check is answered busy.
	var notByAll []string
	if !r.verifyPlaces.do(ctx, r.coverageWait, func() { notByAll = filesNotSignedByAll(data) }) {
		ctx.Error(verifyBusy())
		return
	}
	ctx.JSON(verifyAnswer{Validation: v, FilesNotSignedByAll: notByAll})
}

// verifyContainerLimits bounds what the public check reads of a container itself,
// unpacked: each entry of its file list and signature files to 8 MiB, and all of
// their XML together to 16 MiB. Anybody may send a file here and a small one can
// unpack to much, so the total is far under the 48 MiB the container library
// allows by default, and still holds two signature files of nearly that size. The
// library's bound on XML elements and attributes stands. The files that were
// signed count only toward the library's bound on what a container unpacks to in all.
var verifyContainerLimits = asice.Limits{MaxEntryBytes: 8 << 20, MaxXMLBytes: 16 << 20}

// verifyAnswer is the public check's answer: the shared validation answer,
// unchanged, and beside it what this service reads from the container itself.
type verifyAnswer struct {
	*answer.Validation

	FilesNotSignedByAll []string `json:"filesNotSignedByAll,omitempty"`
}

// filesNotSignedByAll names the files of a signed container that at least one of
// its signatures does not cover, a file changed after signing among them. A
// damaged container is looked at too: the validator finds a signed file by its
// content and may pass one whose files were renamed. None when the file is no
// container this can read. The names are never logged.
func filesNotSignedByAll(data []byte) []string {
	c, err := asice.Coverage(data, asice.WithLimits(verifyContainerLimits))
	if err != nil {
		return nil
	}

	return c.NotCoveredByAll()
}

// recordVerify emits the abuse-evidence event for one verify request,
// fire-and-forget. The event is posted after the request has ended, while the
// address, user agent and correlation id are views over the request's buffer,
// which the server reuses for the next request; so the event takes copies.
func (r *router) recordVerify(ctx *azugo.Context, ip string, size int64, sha, verdict, sessionID string) {
	r.VerifyAudit().Record(audit.VerifyEvent{
		TS:            time.Now().UTC().Format(time.RFC3339),
		IP:            strings.Clone(ip),
		UserAgent:     strings.Clone(ctx.UserAgent()),
		SizeBytes:     size,
		SHA256:        sha,
		Verdict:       verdict,
		CorrelationID: strings.Clone(correlation.FromContext(ctx).CorrelationID),
		SessionID:     sessionID,
	})
}

// verifyClientIP is the caller's address, which the public verify limits and
// evidence are keyed on: the connection's peer, or, when that peer is a proxy the
// service trusts (REVERSE_PROXY_TRUSTED_IPS), the client the proxy names. A
// forwarded header from anyone else is not read, so a caller cannot choose its
// own key. Empty when there is no address.
func verifyClientIP(ctx *azugo.Context) string {
	if ip := ctx.IP(); ip != nil {
		return ip.String()
	}

	return ""
}

// verifyClientKey is what the public check's limits count a caller by: an IPv4
// address by itself, an IPv6 address by its /64 network, which is what one
// subscriber is given and can pick addresses in at will. Empty when there is no
// address.
func verifyClientKey(ctx *azugo.Context) string {
	ip := ctx.IP()
	if ip == nil {
		return ""
	}
	if ip.To4() != nil {
		return ip.String()
	}

	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// inflightGate caps concurrently running requests per client key. A public
// verification legitimately runs tens of seconds, so without this a single
// address could pin many slow upstream sessions inside its rate-limit budget.
type inflightGate struct {
	mu    sync.Mutex
	max   int
	perIP map[string]int
}

func newInflightGate(maxPerKey int) *inflightGate {
	if maxPerKey < 1 {
		maxPerKey = 1
	}

	return &inflightGate{max: maxPerKey, perIP: make(map[string]int)}
}

// acquire reserves a slot for key, reporting false when the key is at its cap.
func (g *inflightGate) acquire(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.perIP[key] >= g.max {
		return false
	}
	g.perIP[key]++

	return true
}

// release frees key's slot, dropping the map entry at zero so the map only
// ever holds in-flight keys.
func (g *inflightGate) release(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if n := g.perIP[key]; n <= 1 {
		delete(g.perIP, key)
	} else {
		g.perIP[key] = n - 1
	}
}
