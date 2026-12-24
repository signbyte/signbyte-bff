package routes

import (
	"bytes"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/go-quicktest/qt"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func observed() (*zap.Logger, *observer.ObservedLogs) {
	core, logs := observer.New(zap.ErrorLevel)

	return zap.New(core), logs
}

// drain reads the guard to its end the way a copy does, answering what it handed on
// and how the read ended.
func drain(g *guardedBody) ([]byte, error) {
	var got []byte
	buf := make([]byte, 1000)
	for {
		n, err := g.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return got, nil
			}

			return got, err
		}
	}
}

func bodyOf(r io.Reader) (io.ReadCloser, *atomic.Int32) {
	closed := &atomic.Int32{}

	return trackedBody{Reader: r, closed: closed}, closed
}

// The reader's shapes: however the source hands its bytes over, one at a time or
// with the end sent along with the last of them, the verdict is the same.
func shapes() map[string]func(io.Reader) io.Reader {
	return map[string]func(io.Reader) io.Reader{
		"plain":        func(r io.Reader) io.Reader { return r },
		"one byte":     iotest.OneByteReader,
		"data and eof": iotest.DataErrReader,
		"half":         iotest.HalfReader,
	}
}

func TestGuardedBodyExactLengthIsHandedOnWhole(t *testing.T) {
	for _, size := range []int64{0, 1, 2, copyChunk - 1, copyChunk, copyChunk + 1, 3*copyChunk + 7} {
		for name, shape := range shapes() {
			if name == "one byte" && size > copyChunk+1 {
				continue
			}
			src, closed := bodyOf(shape(pattern(size)))
			log, logs := observed()
			g := newGuardedBody(src, size, log)

			got, err := drain(g)
			qt.Assert(t, qt.IsNil(err), qt.Commentf("%s, %d bytes", name, size))
			qt.Check(t, qt.Equals(int64(len(got)), size), qt.Commentf("%s, %d bytes", name, size))
			want, _ := io.ReadAll(pattern(size))
			qt.Check(t, qt.IsTrue(bytes.Equal(got, want)), qt.Commentf("%s, %d bytes", name, size))
			qt.Check(t, qt.Equals(logs.Len(), 0))
			qt.Check(t, qt.IsNil(g.Close()))
			qt.Check(t, qt.Equals(int(closed.Load()), 1))
		}
	}
}

// At the reader: a body that ends early, or runs long, never ends cleanly, and
// the last byte the receiver was promised is never handed on.
func TestGuardedBodyThatIsNotTheDeclaredLengthFails(t *testing.T) {
	const size = 100 << 10
	for _, c := range []struct {
		name string
		have int64
		read int64
	}{
		{"one byte short", size - 1, size - 1},
		{"empty", 0, 0},
		{"half", size / 2, size / 2},
		{"one byte long", size + 1, size + 1},
		{"far too long", 10 * size, size + 1},
	} {
		for name, shape := range shapes() {
			if name == "one byte" {
				continue
			}
			t.Run(c.name+" "+name, func(t *testing.T) {
				src, _ := bodyOf(shape(pattern(c.have)))
				log, logs := observed()
				g := newGuardedBody(src, size, log)

				got, err := drain(g)
				qt.Assert(t, qt.IsNotNil(err), qt.Commentf("the read must fail"))
				qt.Check(t, qt.ErrorIs(err, errBodyLength))
				qt.Check(t, qt.IsTrue(int64(len(got)) < size), qt.Commentf("handed on %d of the %d promised", len(got), size))

				lines := logs.FilterMessage("a document's bytes are not the length declared for them").All()
				qt.Assert(t, qt.Equals(len(lines), 1))
				fields := lines[0].ContextMap()
				qt.Check(t, qt.Equals(fields["declaredBytes"], any(int64(size))))
				qt.Check(t, qt.Equals(fields["readBytes"], any(c.read)))
			})
		}
	}
}

// The copy holds back the last byte it has read until the source's body has ended:
// whatever the source has handed over so far, fewer bytes than the declared length have
// been released, so a source that never ends cannot have its last byte taken for the end.
func TestGuardedBodyHoldsBackTheLastByteUntilTheBodyEnds(t *testing.T) {
	const size = 1000
	pr, pw := io.Pipe()
	log, _ := observed()
	g := newGuardedBody(pr, size, log)

	go func() {
		_, _ = pw.Write(make([]byte, size))
		// the body has all its bytes and has not ended yet
	}()

	var released int
	buf := make([]byte, 64)
	for released < size-1 {
		n, err := g.Read(buf)
		qt.Assert(t, qt.IsNil(err))
		released += n
	}
	qt.Check(t, qt.Equals(released, size-1), qt.Commentf("every byte but the last is out"))

	done := make(chan error, 1)
	go func() {
		_, err := g.Read(buf)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the last byte was released before the body ended: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	_ = pw.Close()
	qt.Check(t, qt.IsNil(<-done))
}

func TestGuardedBodyReadErrorIsNotACleanEnd(t *testing.T) {
	cause := errors.New("connection reset")
	src, _ := bodyOf(io.MultiReader(pattern(500), iotest.ErrReader(cause)))
	log, logs := observed()
	g := newGuardedBody(src, 1000, log)

	got, err := drain(g)
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.IsTrue(len(got) < 1000))
	qt.Check(t, qt.Equals(len(logs.FilterMessage("a document's bytes could not be read to the end").All()), 1))
}

// prime refuses what is already known to be wrong before a status is chosen: a small
// document is read to its end, a large one has its first piece read.
func TestGuardedBodyPrime(t *testing.T) {
	small := func(have int64) error {
		src, _ := bodyOf(pattern(have))
		log, _ := observed()

		return newGuardedBody(src, 100, log).prime()
	}
	qt.Check(t, qt.IsNil(small(100)))
	qt.Check(t, qt.IsNotNil(small(99)))
	qt.Check(t, qt.IsNotNil(small(101)))
	qt.Check(t, qt.IsNotNil(small(0)))

	large := func(have int64) error {
		src, _ := bodyOf(pattern(have))
		log, _ := observed()

		return newGuardedBody(src, 3*copyChunk, log).prime()
	}
	qt.Check(t, qt.IsNil(large(3*copyChunk)))
	qt.Check(t, qt.IsNotNil(large(0)))
}
