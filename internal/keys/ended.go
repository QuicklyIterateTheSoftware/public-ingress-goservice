package keys

import (
	"container/heap"
	"time"
)

// endedSet is a map of key ids with a min-heap on until.
type endedSet struct {
	index map[string]*endedEntry
	heap  endedHeap
}

type endedEntry struct {
	id    string
	until time.Time
	at    int
}

func (e *endedSet) until(id string) (time.Time, bool) {
	x, ok := e.index[id]
	if !ok {
		return time.Time{}, false
	}
	return x.until, true
}

// prune drops every entry whose until has passed.
func (e *endedSet) prune(now time.Time) {
	for len(e.heap) > 0 && !e.heap[0].until.After(now) {
		x := heap.Pop(&e.heap).(*endedEntry)
		delete(e.index, x.id)
	}
}

func (e *endedSet) add(id string, until time.Time) {
	if x, ok := e.index[id]; ok {
		if until.After(x.until) {
			x.until = until
			heap.Fix(&e.heap, x.at)
		}
		return
	}
	x := &endedEntry{id: id, until: until}
	heap.Push(&e.heap, x)
	e.index[id] = x
	if len(e.heap) > MaxEnded {
		y := heap.Pop(&e.heap).(*endedEntry)
		delete(e.index, y.id)
	}
}

type endedHeap []*endedEntry

func (h endedHeap) Len() int           { return len(h) }
func (h endedHeap) Less(i, j int) bool { return h[i].until.Before(h[j].until) }
func (h endedHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].at, h[j].at = i, j
}
func (h *endedHeap) Push(x any) {
	e := x.(*endedEntry)
	e.at = len(*h)
	*h = append(*h, e)
}
func (h *endedHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	return e
}
