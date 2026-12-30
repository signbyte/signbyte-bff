package routes

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net/http"
	"strings"
	"testing"
	"time"

	api "github.com/signbyte/signbyte-bff"
	"github.com/signbyte/signbyte-bff/clients"

	"azugo.io/azugo"
	answer "github.com/gmb-lib/go-validation-answer/v2"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

const (
	signPath = "/api/portal/v1/envelopes/env-1/slots/s-1/sign"
	// The job path of a slot and the abandon path of the job the stubs begin.
	slotJobPath = "/slots/s-1/job"
	abandonPath = "/api/v1/signings/job-1/abandon"
)

// confirmApp starts the app with the envelope and signing clients over one doer and
// a signed-in session.
func confirmApp(t *testing.T, doer *routingDoer) (*azugo.TestApp, string) {
	t.Helper()

	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	app.SetEnvelope(clients.NewEnvelope(doer, "http://envelope:8080", "svc:envelope"))
	app.SetSignflow(clients.NewSignflow(doer, "http://signflow:8080", "svc:signflow"))

	const sid = "confirm-sid"
	putSession(t, app, sid)

	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)

	return ta, sid
}

// signDoer stubs an eligible slot, a begun signing answering job, the recording
// of the job with recordStatus, and the abandoning with abandonStatus.
func signDoer(job string, recordStatus, abandonStatus int) *routingDoer {
	return &routingDoer{routes: []routedResponse{
		{method: http.MethodGet, contains: "/slots/s-1/eligible", status: 200, body: []byte(`{"eligible":true}`)},
		{method: http.MethodPost, contains: abandonPath, status: abandonStatus, body: []byte(`{}`)},
		{method: http.MethodPost, contains: "/api/v1/signings", status: 201, body: []byte(job)},
		{method: http.MethodPost, contains: slotJobPath, status: recordStatus, body: []byte(
			`{"type":"about:blank","title":"Slot is not open","status":409,"code":"err:envelope:notOpen"}`)},
	}}
}

func postConfirm(t *testing.T, ta *azugo.TestApp, sid string, confirmed any) (int, []byte) {
	t.Helper()

	body := map[string]any{"documentId": "doc-1", "flow": "eparakstsMobile", "sigFormat": "XAdES"}
	if confirmed != nil {
		body["confirmedFiles"] = confirmed
	}
	tc := ta.TestClient()
	resp, err := tc.PostJSON(signPath, body, tc.WithCookie("portal_session", sid))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode(), append([]byte(nil), resp.Body()...)
}

func countCalls(d *routingDoer, part string) int {
	n := 0
	for _, c := range d.calls {
		if strings.Contains(c, part) {
			n++
		}
	}

	return n
}

// What signflow answers as confirmed is what is recorded with the job: not what
// the page sent.
func TestSignSlotPassesAndRecordsConfirmedFiles(t *testing.T) {
	doer := signDoer(`{"jobId":"job-1","state":"awaiting_redirect","confirmedFiles":["b.txt"]}`, 200, 204)
	ta, sid := confirmApp(t, doer)

	status, body := postConfirm(t, ta, sid, []string{"b.txt", "c.txt"})
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated))

	var sent struct {
		ConfirmedFiles []string `json:"confirmedFiles"`
	}
	qt.Assert(t, qt.IsNil(json.Unmarshal(doer.signBody, &sent)))
	qt.Check(t, qt.DeepEquals(sent.ConfirmedFiles, []string{"b.txt", "c.txt"}))

	// The recording is the last call, so lastBody is its body.
	qt.Assert(t, qt.StringContains(doer.calls[len(doer.calls)-1], slotJobPath))
	var recorded map[string]any
	qt.Assert(t, qt.IsNil(json.Unmarshal(doer.lastBody, &recorded)))
	qt.Check(t, qt.DeepEquals(recorded, map[string]any{"jobId": "job-1", "confirmedFiles": []any{"b.txt"}}))

	var job map[string]any
	qt.Assert(t, qt.IsNil(json.Unmarshal(body, &job)))
	qt.Check(t, qt.DeepEquals(job["confirmedFiles"], any([]any{"b.txt"})))
	qt.Check(t, qt.Equals(countCalls(doer, "/abandon"), 0))
}

// With nothing to confirm no new field leaves this service, so an older signing
// or envelope service sees what it saw before.
func TestSignSlotWithoutConfirmedFilesSendsNone(t *testing.T) {
	doer := signDoer(`{"jobId":"job-1","state":"awaiting_redirect"}`, 200, 204)
	ta, sid := confirmApp(t, doer)

	status, body := postConfirm(t, ta, sid, nil)
	qt.Assert(t, qt.Equals(status, fasthttp.StatusCreated))
	for _, b := range [][]byte{doer.signBody, doer.lastBody, body} {
		qt.Check(t, qt.IsFalse(bytes.Contains(b, []byte("confirmedFiles"))))
	}
}

// A signature over a confirmed file must not exist without its record.
func TestSignSlotAbandonsWhenConfirmationCannotBeRecorded(t *testing.T) {
	for name, abandonStatus := range map[string]int{"abandoned": 204, "abandon fails too": 500} {
		t.Run(name, func(t *testing.T) {
			doer := signDoer(`{"jobId":"job-1","state":"awaiting_redirect","authorizeUrl":"https://idp/x","confirmedFiles":["b.txt"]}`,
				409, abandonStatus)
			ta, sid := confirmApp(t, doer)

			status, body := postConfirm(t, ta, sid, []string{"b.txt"})
			qt.Check(t, qt.Equals(status, fasthttp.StatusConflict))
			qt.Check(t, qt.StringContains(string(body), `"err:envelope:notOpen"`))
			// Nothing of the begun signing reaches the page.
			qt.Check(t, qt.IsFalse(bytes.Contains(body, []byte("job-1"))))
			qt.Check(t, qt.IsFalse(bytes.Contains(body, []byte("https://idp/x"))))
			qt.Check(t, qt.Equals(countCalls(doer, abandonPath), 1))
		})
	}
}

// With nothing confirmed the recording stays best-effort.
func TestSignSlotRecordingFailureWithoutConfirmationKeepsTheSigning(t *testing.T) {
	doer := signDoer(`{"jobId":"job-1","state":"awaiting_redirect"}`, 500, 204)
	ta, sid := confirmApp(t, doer)

	status, body := postConfirm(t, ta, sid, nil)
	qt.Check(t, qt.Equals(status, fasthttp.StatusCreated))
	qt.Check(t, qt.StringContains(string(body), "job-1"))
	qt.Check(t, qt.Equals(countCalls(doer, "/abandon"), 0))
}

func TestSignSlotRelaysFilesNotSignedByAll(t *testing.T) {
	doer := &routingDoer{routes: []routedResponse{
		{method: http.MethodGet, contains: "/slots/s-1/eligible", status: 200, body: []byte(`{"eligible":true}`)},
		{method: http.MethodPost, contains: "/api/v1/signings", status: 409, body: []byte(
			`{"type":"about:blank","title":"A file is not signed by all","status":409,"code":"err:signing:filesNotSignedByAll","source":"signflow"}`)},
	}}
	ta, sid := confirmApp(t, doer)

	status, body := postConfirm(t, ta, sid, nil)
	qt.Check(t, qt.Equals(status, fasthttp.StatusConflict))
	qt.Check(t, qt.StringContains(string(body), `"err:signing:filesNotSignedByAll"`))
	qt.Check(t, qt.Equals(countCalls(doer, slotJobPath), 0))
}

func TestSignSlotRefusesBadConfirmedFiles(t *testing.T) {
	cases := map[string][]string{
		"empty name":      {"a.txt", ""},
		"too long a name": {strings.Repeat("a", 1025)},
		"too many":        strings.Split(strings.TrimSuffix(strings.Repeat("a,", 1001), ","), ","),
	}
	for name, confirmed := range cases {
		t.Run(name, func(t *testing.T) {
			doer := signDoer(`{"jobId":"job-1"}`, 200, 204)
			ta, sid := confirmApp(t, doer)

			status, _ := postConfirm(t, ta, sid, confirmed)
			qt.Check(t, qt.Equals(status, fasthttp.StatusUnprocessableEntity))
			qt.Check(t, qt.Equals(len(doer.calls), 0))
		})
	}

	t.Run("at the limits", func(t *testing.T) {
		names := strings.Split(strings.TrimSuffix(strings.Repeat("a,", 999), ","), ",")
		names = append(names, strings.Repeat("a", 1024))
		ta, sid := confirmApp(t, signDoer(`{"jobId":"job-1"}`, 200, 204))

		status, _ := postConfirm(t, ta, sid, names)
		qt.Check(t, qt.Equals(status, fasthttp.StatusCreated))
	})
}

// Every viewer of the envelope sees what a slot's signer confirmed.
func TestGetEnvelopeShowsConfirmedFilesToACoSigner(t *testing.T) {
	doer := &routingDoer{routes: []routedResponse{
		{method: http.MethodGet, contains: "/api/v1/envelopes/env-1", status: 200, body: []byte(
			`{"envelope":{"id":"env-1","owner":"somebody-else","status":"completed","version":2},` +
				`"slots":[{"id":"s-1","orderIndex":1,"confirmedFiles":["b.txt"]},{"id":"s-2","orderIndex":2}],"documents":[]}`)},
	}}
	ta, sid := confirmApp(t, doer)

	tc := ta.TestClient()
	resp, err := tc.Get("/api/portal/v1/envelopes/env-1", tc.WithCookie("portal_session", sid))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))

	var out struct {
		Slots []map[string]any `json:"slots"`
	}
	qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &out)))
	qt.Assert(t, qt.Equals(len(out.Slots), 2))
	qt.Check(t, qt.DeepEquals(out.Slots[0]["confirmedFiles"], any([]any{"b.txt"})))
	_, has := out.Slots[1]["confirmedFiles"]
	qt.Check(t, qt.IsFalse(has))
}

// The document service's mark on an inner file reaches the page wherever inner
// files are answered; an unmarked file gets no field.
func TestInnerFilesKeepTheNotSignedByAllMark(t *testing.T) {
	inner := `"innerFiles":[{"name":"a.txt","size":1},{"name":"b.txt","size":1,"notSignedByAll":true},` +
		`{"name":"c.asice","size":1,"notSignedByAll":true,"holdsUnsignedFile":true}]`
	doer := &routingDoer{routes: []routedResponse{
		{method: http.MethodGet, contains: "/documents/doc-1/chain", status: 200, body: []byte(`{"id":"doc-1",` + inner + `}`)},
		{method: http.MethodGet, contains: "/documents/doc-1", status: 200, body: []byte(`{"id":"doc-1",` + inner + `}`)},
		{method: http.MethodPost, contains: "/documents/doc-1/rebundle", status: 200, body: []byte(`{"id":"doc-1",` + inner + `}`)},
		{method: http.MethodPost, contains: "/documents/bundle", status: 200, body: []byte(`{"id":"doc-1",` + inner + `}`)},
	}}

	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	app.SetDocuments(clients.NewDocuments(doer, "http://document:8080", "svc:document"))
	const sid = "inner-sid"
	putSession(t, app, sid)
	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	defer ta.Stop()

	tc := ta.TestClient()
	cookie := tc.WithCookie("portal_session", sid)
	answers := map[string]func() (*fasthttp.Response, error){
		"document": func() (*fasthttp.Response, error) { return tc.Get("/api/portal/v1/documents/doc-1", cookie) },
		"chain":    func() (*fasthttp.Response, error) { return tc.Get("/api/portal/v1/documents/doc-1/chain", cookie) },
		"bundle": func() (*fasthttp.Response, error) {
			return tc.PostJSON("/api/portal/v1/documents/bundle", map[string]any{"sourceIds": []string{"x", "y"}}, cookie)
		},
		"rebundle": func() (*fasthttp.Response, error) {
			return tc.PostJSON("/api/portal/v1/documents/doc-1/rebundle",
				map[string]any{"entries": []map[string]any{{"name": "a.txt"}, {"name": "b.txt"}}}, cookie)
		},
	}
	for name, call := range answers {
		t.Run(name, func(t *testing.T) {
			resp, err := call()
			qt.Assert(t, qt.IsNil(err))
			defer fasthttp.ReleaseResponse(resp)

			var out struct {
				InnerFiles []map[string]any `json:"innerFiles"`
			}
			qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &out)), qt.Commentf("%d %s", resp.StatusCode(), resp.Body()))
			// Whole objects: a mark that is not set has no field.
			qt.Check(t, qt.DeepEquals(out.InnerFiles, []map[string]any{
				{"name": "a.txt", "size": 1.0},
				{"name": "b.txt", "size": 1.0, "notSignedByAll": true},
				{"name": "c.asice", "size": 1.0, "notSignedByAll": true, "holdsUnsignedFile": true},
			}))
		})
	}
}

// testContainer builds a signed container by hand: the given files, and one
// signature for each set of names, carrying the digests of the signed content.
// changed names a file whose content is altered after the digests are taken.
func testContainer(t *testing.T, changed string, files []string, signatures ...[]string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, method uint16, content string) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		qt.Assert(t, qt.IsNil(err))
		_, err = w.Write([]byte(content))
		qt.Assert(t, qt.IsNil(err))
	}
	content := func(name string) string { return "content of " + name }

	// The mimetype entry is written raw: stored first, with its sizes in the local
	// header and no data descriptor, as the container form requires.
	mimetype := []byte("application/vnd.etsi.asic-e+zip")
	mw, err := zw.CreateRaw(&zip.FileHeader{Name: "mimetype", Method: zip.Store, CRC32: crc32.ChecksumIEEE(mimetype),
		CompressedSize64: uint64(len(mimetype)), UncompressedSize64: uint64(len(mimetype))})
	qt.Assert(t, qt.IsNil(err))
	_, err = mw.Write(mimetype)
	qt.Assert(t, qt.IsNil(err))
	manifest := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">` +
		`<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.etsi.asic-e+zip"/>`
	for _, f := range files {
		manifest += `<manifest:file-entry manifest:full-path="` + f + `" manifest:media-type="text/plain"/>`
		body := content(f)
		if f == changed {
			body += " changed"
		}
		add(f, zip.Deflate, body)
	}
	add("META-INF/manifest.xml", zip.Deflate, manifest+`</manifest:manifest>`)

	for i, signed := range signatures {
		refs := ""
		for _, name := range signed {
			sum := sha256.Sum256([]byte(content(name)))
			refs += `<ds:Reference URI="` + name + `">` +
				`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>` +
				`<ds:DigestValue>` + base64.StdEncoding.EncodeToString(sum[:]) + `</ds:DigestValue></ds:Reference>`
		}
		add(fmt.Sprintf("META-INF/signatures%d.xml", i), zip.Deflate, `<?xml version="1.0" encoding="UTF-8"?>`+
			`<asic:XAdESSignatures xmlns:asic="http://uri.etsi.org/02918/v1.2.1#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`+
			fmt.Sprintf(`<ds:Signature Id="S%d">`, i)+`<ds:SignedInfo>`+refs+`</ds:SignedInfo>`+
			`<ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature></asic:XAdESSignatures>`)
	}
	qt.Assert(t, qt.IsNil(zw.Close()))

	return buf.Bytes()
}

// What anybody may send is read within bounds: a file list or a signature file that
// unpacks to more is refused before the provider is asked, while a signed file of that
// size is nothing special.
func TestVerifyBoundsWhatItReadsOfAContainer(t *testing.T) {
	big := strings.Repeat("x", 9<<20)
	packed := func(name, content string) []byte {
		data := testContainer(t, "", []string{"a.txt"}, []string{"a.txt"})
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		qt.Assert(t, qt.IsNil(err))
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, f := range zr.File {
			if f.Name != name {
				qt.Assert(t, qt.IsNil(zw.Copy(f)))
			}
		}
		w, err := zw.Create(name)
		qt.Assert(t, qt.IsNil(err))
		_, err = w.Write([]byte(content))
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.IsNil(zw.Close()))

		return buf.Bytes()
	}

	for _, c := range []struct {
		name string
		data []byte
		want int
	}{
		{"a big file list", packed("META-INF/manifest.xml", "<!--"+big+"-->"), fasthttp.StatusRequestEntityTooLarge},
		{"a big signature file", packed("META-INF/signatures7.xml", "<!--"+big+"-->"), fasthttp.StatusRequestEntityTooLarge},
		{"a big file beside", packed("b.txt", big), fasthttp.StatusOK},
	} {
		t.Run(c.name, func(t *testing.T) {
			stub := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
			app := verifyTestApp(t, stub, &verifyEventsDoer{done: make(chan struct{}, 1)})
			app.Start(t)
			defer app.Stop()

			resp := postVerify(t, app, "c.asice", c.data)
			defer fasthttp.ReleaseResponse(resp)
			qt.Check(t, qt.Equals(resp.StatusCode(), c.want), qt.Commentf("%s", resp.Body()))
		})
	}
}

// The public check names the files not every signer signed, beside the
// validation answer, which stays field for field as the report makes it.
func TestVerifyNamesFilesNotSignedByAll(t *testing.T) {
	files := []string{"a.txt", "b.txt"}
	cases := []struct {
		name     string
		filename string
		data     []byte
		want     any
	}{
		{"mixed", "c.asice", testContainer(t, "", files, []string{"a.txt"}), []any{"b.txt"}},
		{"two rounds", "c.edoc", testContainer(t, "", files, []string{"a.txt"}, files), []any{"b.txt"}},
		{"every file by every signature", "c.asice", testContainer(t, "", files, files), nil},
		{"a signed file changed", "c.asice", testContainer(t, "a.txt", files, []string{"a.txt"}), []any{"a.txt", "b.txt"}},
		{"a signed file renamed", "c.asice", testContainer(t, "", files, []string{"c.txt"}), []any{"a.txt", "b.txt"}},
		{"a signed PDF", "signed.pdf", signedSamplePDF(), nil},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			stub := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
			events := &verifyEventsDoer{done: make(chan struct{}, 1)}
			app := verifyTestApp(t, stub, events)
			app.Start(t)
			defer app.Stop()

			resp := postVerify(t, app, c.filename, c.data)
			defer fasthttp.ReleaseResponse(resp)
			qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK), qt.Commentf("%s", resp.Body()))

			var got map[string]any
			qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &got)))
			names, has := got["filesNotSignedByAll"]
			qt.Check(t, qt.Equals(has, c.want != nil))
			qt.Check(t, qt.DeepEquals(names, c.want))
			delete(got, "filesNotSignedByAll")

			v, err := answer.NormalizeReport([]byte(sampleV2Report))
			qt.Assert(t, qt.IsNil(err))
			stamp, _ := got["validatedAt"].(string)
			_, err = time.Parse(time.RFC3339, stamp)
			qt.Assert(t, qt.IsNil(err))
			v.ValidatedAt = stamp
			raw, err := json.Marshal(v)
			qt.Assert(t, qt.IsNil(err))
			var want map[string]any
			qt.Assert(t, qt.IsNil(json.Unmarshal(raw, &want)))
			qt.Check(t, qt.DeepEquals(got, want))
		})
	}
}
