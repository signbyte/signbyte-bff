package routes

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// blankFormPDF is samplePDF with a form that has a place to sign and nothing in
// it: a signature field without a value, as a form waiting to be signed has.
func blankFormPDF() []byte {
	base := samplePDF()
	prevXref := bytes.Index(base, []byte("xref"))

	var b bytes.Buffer
	b.Write(base)
	offsets := map[int]int{}
	obj := func(num int, body string) {
		offsets[num] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", num, body)
	}
	obj(4, "<< /FT /Sig /T (Signature1) /Type /Annot /Subtype /Widget /Rect [0 0 0 0] /F 132 /P 3 0 R >>")
	obj(1, "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>")

	xrefAt := b.Len()
	fmt.Fprintf(&b, "xref\n0 1\n0000000000 65535 f \n1 1\n%010d 00000 n \n4 1\n%010d 00000 n \n",
		offsets[1], offsets[4])
	fmt.Fprintf(&b, "trailer\n<< /Size 5 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", prevXref, xrefAt)

	return b.Bytes()
}

// A PDF that carries no signature is answered "not signed", whether it is a form
// waiting to be signed or a file that is damaged: nothing goes to the provider.
func TestVerifyPDFWithoutSignatureIsNotSigned(t *testing.T) {
	for name, data := range map[string][]byte{
		"a blank form with an empty signature field": blankFormPDF(),
		"a damaged PDF": []byte("%PDF-1.4 then garbage"),
	} {
		t.Run(name, func(t *testing.T) {
			stub := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
			app := verifyTestApp(t, stub, nil)
			app.Start(t)
			defer app.Stop()

			resp := postVerify(t, app, "form.pdf", data)
			defer fasthttp.ReleaseResponse(resp)
			qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusUnprocessableEntity))
			qt.Check(t, qt.StringContains(string(resp.Body()), "err:verify:notSigned"))
			qt.Check(t, qt.Equals(stub.calls, 0))
		})
	}
}

// rewriteContainer is data with each entry's content passed through change, and
// the entries of added after them.
func rewriteContainer(t *testing.T, data []byte, change func(name string, content []byte) []byte, added map[string]string) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	qt.Assert(t, qt.IsNil(err))
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		if f.Name == "mimetype" {
			qt.Assert(t, qt.IsNil(zw.Copy(f)))

			continue
		}
		rc, err := f.Open()
		qt.Assert(t, qt.IsNil(err))
		var content bytes.Buffer
		_, err = content.ReadFrom(rc)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.IsNil(rc.Close()))
		w, err := zw.Create(f.Name)
		qt.Assert(t, qt.IsNil(err))
		_, err = w.Write(change(f.Name, content.Bytes()))
		qt.Assert(t, qt.IsNil(err))
	}
	for name, content := range added {
		w, err := zw.Create(name)
		qt.Assert(t, qt.IsNil(err))
		_, err = w.Write([]byte(content))
		qt.Assert(t, qt.IsNil(err))
	}
	qt.Assert(t, qt.IsNil(zw.Close()))

	return buf.Bytes()
}

// containerWithXML is a container of two files and three signatures, the last of
// which covers one file only, whose file list and signature files are total bytes
// of XML together. The bytes are added as comments, evenly, so each file stays
// under the bound of a single entry.
func containerWithXML(t *testing.T, total int) []byte {
	t.Helper()
	files := []string{"a.txt", "b.txt"}
	data := testContainer(t, "", files, files, files, []string{"a.txt"})

	have := 0
	rewriteContainer(t, data, func(name string, content []byte) []byte {
		if strings.HasPrefix(name, "META-INF/") {
			have += len(content)
		}

		return content
	}, nil)

	const frame = len("<!---->")
	left, pads := total-have, 3

	return rewriteContainer(t, data, func(name string, content []byte) []byte {
		if !strings.HasPrefix(name, "META-INF/signatures") {
			return content
		}
		size := left / pads
		left, pads = left-size, pads-1
		at := bytes.LastIndex(content, []byte("</"))
		out := append([]byte{}, content[:at]...)
		out = append(out, "<!--"+strings.Repeat("x", size-frame)+"-->"...)

		return append(out, content[at:]...)
	}, nil)
}

// The signature files and the file list of a container are held to 16 MiB all
// together, each of them small enough by itself. Up to the bound the check runs
// and still names the file not every signature covers; a byte over, it is refused
// before the provider is asked.
func TestVerifyBoundsAllTheXMLOfAContainer(t *testing.T) {
	const bound = 16 << 20

	for _, c := range []struct {
		name string
		size int
		want int
	}{
		{"at the bound", bound, fasthttp.StatusOK},
		{"a byte over", bound + 1, fasthttp.StatusRequestEntityTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			stub := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
			app := verifyTestApp(t, stub, &verifyEventsDoer{done: make(chan struct{}, 1)})
			app.Start(t)
			defer app.Stop()

			resp := postVerify(t, app, "c.asice", containerWithXML(t, c.size))
			defer fasthttp.ReleaseResponse(resp)
			qt.Assert(t, qt.Equals(resp.StatusCode(), c.want), qt.Commentf("%s", resp.Body()))
			if c.want != fasthttp.StatusOK {
				qt.Check(t, qt.StringContains(string(resp.Body()), "err:verify:fileTooLarge"))
				qt.Check(t, qt.StringContains(string(resp.Body()), "the container holds more than this check reads"))
				qt.Check(t, qt.Equals(stub.calls, 0))

				return
			}
			var got struct {
				FilesNotSignedByAll []string `json:"filesNotSignedByAll"`
			}
			qt.Assert(t, qt.IsNil(json.Unmarshal(resp.Body(), &got)))
			qt.Check(t, qt.DeepEquals(got.FilesNotSignedByAll, []string{"b.txt"}))
			qt.Check(t, qt.Equals(stub.calls, 1))
		})
	}
}

// A small container whose signature file is full of elements is refused as too
// large, and quickly: the elements are counted before any is decoded.
func TestVerifyRefusesASignatureFileFullOfElements(t *testing.T) {
	files := []string{"a.txt"}
	data := rewriteContainer(t, testContainer(t, "", files, files),
		func(_ string, content []byte) []byte { return content },
		map[string]string{"META-INF/signatures7.xml": "<r>" + strings.Repeat("<a/>", 100_000) + "</r>"})
	qt.Assert(t, qt.IsTrue(len(data) < 64<<10), qt.Commentf("%d bytes packed", len(data)))

	stub := &verifyStubDoer{status: 200, body: []byte(sampleV2Report)}
	app := verifyTestApp(t, stub, &verifyEventsDoer{done: make(chan struct{}, 1)})
	app.Start(t)
	defer app.Stop()

	started := time.Now()
	resp := postVerify(t, app, "c.asice", data)
	defer fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.IsTrue(time.Since(started) < 10*time.Second), qt.Commentf("%s", time.Since(started)))
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusRequestEntityTooLarge), qt.Commentf("%s", resp.Body()))
	qt.Check(t, qt.StringContains(string(resp.Body()), "err:verify:fileTooLarge"))
	qt.Check(t, qt.StringContains(string(resp.Body()), "the container holds more than this check reads"))
	qt.Check(t, qt.Equals(stub.calls, 0))
}
