package routes

import (
	"iter"
	"strconv"
	"sync"

	"github.com/valyala/fasthttp"

	pkerrors "github.com/gmb-lib/go-platform-kit/errors"
)

// The document service is reached as this service on a person's behalf, but a slow
// upload still holds the memory of its body here until it ends, so one person holding
// many slow uploads would take that from everyone. Each person may therefore have only
// a few document uploads open at once, counted here in this process and keyed by the
// session's subject. An upload holds its slot from the moment the route starts to the
// moment the handler returns.

// uploadsBusyRetryAfter is what a person refused for having too many uploads open is
// told to wait, in seconds, before asking again.
const uploadsBusyRetryAfter = 5

// uploadSlots counts the document uploads each person has open.
type uploadSlots struct {
	mu    sync.Mutex
	limit int
	open  map[string]int
}

func newUploadSlots(limit int) *uploadSlots {
	if limit < 1 {
		limit = 1
	}

	return &uploadSlots{limit: limit, open: map[string]int{}}
}

// acquire takes one of who's slots, or reports that all of them are taken.
func (s *uploadSlots) acquire(who string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.open[who] >= s.limit {
		return false
	}
	s.open[who]++

	return true
}

// release gives one of who's slots back.
func (s *uploadSlots) release(who string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.open[who]--; s.open[who] <= 0 {
		delete(s.open, who)
	}
}

// held says how many slots who has taken.
func (s *uploadSlots) held(who string) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.open[who]
}

// busyProblem is the refusal of a person who has too many uploads open: a problem that
// also says when to ask again. The header is carried by the error because a header set
// before ctx.Error is lost when the error is rendered.
type busyProblem struct {
	*pkerrors.Problem
	retryAfter int
}

func (e *busyProblem) Unwrap() error { return e.Problem }

// ErrorHeaders adds Retry-After to the rendered answer.
func (e *busyProblem) ErrorHeaders() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		yield("Retry-After", strconv.Itoa(e.retryAfter))
	}
}

// uploadsBusy is the 429 answer to a person at their limit of open uploads.
func uploadsBusy() error {
	return &busyProblem{
		Problem: pkerrors.NewProblem("err:files:busy",
			pkerrors.WithStatus(fasthttp.StatusTooManyRequests),
			pkerrors.WithTitle("Too many files at once"),
			pkerrors.WithPublicDetail("You already have as many files being sent as one person may at a time; wait for one to finish and try again.")),
		retryAfter: uploadsBusyRetryAfter,
	}
}
