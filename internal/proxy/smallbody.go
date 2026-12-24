package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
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
	// of one address: 8 MiB in all (config.Budget counts them).
	maxReading           = 1024
	maxReadingPerAddress = 32
)

// bodyReads counts the small bodies being read, per address.
type bodyReads struct {
	mu   sync.Mutex
	all  int
	from map[string]int
}

func (c *bodyReads) begin(address string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.all >= maxReading || address != "" && c.from[address] >= maxReadingPerAddress {
		return false
	}
	if c.from == nil {
		c.from = map[string]int{}
	}
	c.all++
	c.from[address]++
	return true
}

func (c *bodyReads) end(address string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.all--
	if c.from[address]--; c.from[address] == 0 {
		delete(c.from, address)
	}
}

var (
	errReadingFull = errors.New("too many request bodies at once")
	errBodySlow    = errors.New("the request body did not come")
)

// readSmall reads the body of r when it is small, and the first part of a
// larger one, and puts what it read back in front of the rest.
func (h *Handler) readSmall(w http.ResponseWriter, r *http.Request, address string) error {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	if !h.bodies.begin(address) {
		return errReadingFull
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(orDefault(h.SmallBodyTime, smallBodyTime)))
	var got bytes.Buffer
	n, err := io.Copy(&got, io.LimitReader(r.Body, smallBody))
	h.bodies.end(address)
	if err != nil {
		return errBodySlow
	}
	_ = rc.SetReadDeadline(time.Time{})
	switch {
	case n == smallBody: // there can be more
		r.Body = prefixed{io.MultiReader(&got, r.Body), r.Body}
	case n == 0:
		r.Body, r.ContentLength = http.NoBody, 0
	default:
		r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(&got), n, nil
	}
	return nil
}

type prefixed struct {
	io.Reader
	io.Closer
}
