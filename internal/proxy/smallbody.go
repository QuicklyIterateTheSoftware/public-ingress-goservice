package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/fair"
)

// A request takes a place only when its body, if it is small, is here. An
// address holds a quarter of a session's places at most (Limits), so without
// this, four addresses that send a few bytes and then wait would hold them
// all, and a service cannot end a request whose body it is still reading. A
// larger body is forwarded as it comes: its first part is here, so a service
// that takes none that long, or not from this client, answers at once.
const (
	// smallBody is the most that is read before a request takes a place.
	smallBody = 8 << 10
	// smallBodyTime is how long a client may take to send that much. It is
	// below what MinRate asks of a body.
	smallBodyTime = 10 * time.Second
	// maxReading caps the bodies read at once, maxReadingPerAddress those
	// of one address on one host. Half of them is reserved for the hosts
	// (package fair). Each costs a stream, its goroutine and what came of
	// it, 48 KiB (config.Budget counts them).
	maxReading           = 256
	maxReadingPerAddress = 8
)

// beginBody takes one of the bodies read at once, or reports false.
func (h *Handler) beginBody(host string, sources []string) bool {
	h.bodiesMu.Lock()
	defer h.bodiesMu.Unlock()
	if h.bodies == nil {
		h.bodies, h.bodiesFrom = fair.Shared(maxReading, h.hostSet()), addrCounts{}
	}
	if !h.bodies.Room(host) || !h.bodiesFrom.room(sources, host, runningCaps(maxReadingPerAddress, maxReading)) {
		return false
	}
	h.bodies.Take(host, 1)
	h.bodiesFrom.add(sources, host, 1)
	return true
}

func (h *Handler) endBody(host string, sources []string) {
	h.bodiesMu.Lock()
	defer h.bodiesMu.Unlock()
	h.bodies.Give(host)
	h.bodiesFrom.add(sources, host, -1)
}

var (
	errReadingFull = errors.New("too many request bodies at once")
	errBodySlow    = errors.New("the request body did not come")
)

// readSmall reads the body of r when it is small, and the first part of a
// larger one, and puts what it read back in front of the rest. whole tells
// that nothing more comes from the client.
func (h *Handler) readSmall(w http.ResponseWriter, r *http.Request, host string, sources []string) (whole bool, err error) {
	if r.Body == nil || r.Body == http.NoBody {
		return true, nil
	}
	if !h.beginBody(host, sources) {
		return false, errReadingFull
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(orDefault(h.SmallBodyTime, smallBodyTime)))
	size := int64(smallBody)
	if r.ContentLength >= 0 {
		size = min(size, r.ContentLength)
	}
	got, n := make([]byte, size), 0
	whole = r.ContentLength >= 0 && r.ContentLength <= smallBody
	for n < len(got) && err == nil {
		var m int
		m, err = r.Body.Read(got[n:])
		n += m
	}
	h.endBody(host, sources)
	if errors.Is(err, io.EOF) {
		whole = true
	} else if err != nil {
		return false, errBodySlow
	}
	_ = rc.SetReadDeadline(time.Time{})
	switch front := bytes.NewReader(got[:n]); {
	case !whole:
		r.Body = prefixed{io.MultiReader(front, r.Body), r.Body}
	case n == 0:
		r.Body, r.ContentLength = http.NoBody, 0
	default:
		r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(front), int64(n), nil
	}
	return whole, nil
}

type prefixed struct {
	io.Reader
	io.Closer
}
