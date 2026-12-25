package fair

import (
	"fmt"
	"math/rand/v2"
	"testing"
)

func TestGuarantee(t *testing.T) {
	for _, c := range []struct{ total, hosts, want int }{
		{64, 0, 0}, {64, 1, 32}, {64, 2, 16}, {64, 3, 10}, {64, 32, 1}, {64, 33, 1}, {64, 64, 1}, {64, 65, 0}, {1, 1, 1}, {2, 1, 1},
	} {
		if got := Guarantee(c.total, c.hosts); got != c.want {
			t.Errorf("Guarantee(%d, %d) = %d, want %d", c.total, c.hosts, got, c.want)
		}
	}
}

// One host alone may take every place, as in qits-public; a pool without
// hosts is a plain limit.
func TestOneHostMayTakeEverything(t *testing.T) {
	for _, hosts := range [][]string{{"a"}, nil} {
		p := New(8, hosts)
		for range 8 {
			if !p.Room("a") {
				t.Fatalf("%v: no room at %d of 8", hosts, p.Running())
			}
			p.Take("a", 1)
		}
		if p.Room("a") {
			t.Errorf("%v: a ninth place", hosts)
		}
	}
}

// Whatever the others take, in whatever order: a host always finds its
// reserved places free, never more than total are taken, and a place that
// Yields makes room for the host that wants it.
func TestAReservedPlaceIsAlwaysFree(t *testing.T) {
	for _, n := range []int{1, 2, 3, 7, 20, 40, 64} {
		hosts := make([]string, n)
		for i := range hosts {
			hosts[i] = fmt.Sprintf("h%d", i)
		}
		p := New(64, hosts)
		callers := append([]string{"unknown"}, hosts...)
		rnd := rand.New(rand.NewPCG(1, uint64(n)))
		for step := range 20000 {
			// The first hosts are greedy.
			h := callers[rnd.IntN(rnd.IntN(len(callers))+1)]
			switch {
			case rnd.IntN(3) == 0 && p.Used(h) > 0:
				p.Give(h)
			case p.Room(h):
				p.Take(h, 1)
			default:
				for _, from := range callers {
					if p.Used(from) == 0 || !p.Yields(from, h) {
						continue
					}
					p.Give(from)
					if !p.Room(h) {
						t.Fatalf("%d hosts, step %d: the place of %s made no room for %s", n, step, from, h)
					}
					p.Take(from, 1)
				}
			}
			if p.Running() > p.Total() {
				t.Fatalf("%d hosts: %d places taken of %d", n, p.Running(), p.Total())
			}
			for _, h := range hosts {
				if p.Used(h) < Guarantee(64, n) && !p.Room(h) {
					t.Fatalf("%d hosts, step %d: %s holds %d and finds no place", n, step, h, p.Used(h))
				}
			}
		}
	}
}

// A host takes no place of one that holds only its reserved part, and an
// exchange never turns around at once.
func TestYields(t *testing.T) {
	p := New(16, []string{"a", "b", "c"}) // 2 reserved each
	p.Take("a", 10)
	p.Take("b", 2)
	p.Take("c", 4)
	for _, c := range []struct {
		from, to string
		want     bool
	}{{"a", "a", true}, {"a", "b", true}, {"a", "c", true}, {"b", "a", false}, {"b", "c", false}, {"c", "a", false}, {"c", "b", true}, {"unknown", "a", false}} {
		if got := p.Yields(c.from, c.to); got != c.want {
			t.Errorf("Yields(%s, %s) = %v", c.from, c.to, got)
		}
	}
	p.Give("c")
	if p.Yields("c", "b") {
		t.Error("c holds 3 and b 2: after the exchange b could take it back")
	}
}

// A shared pool follows its set: a host that joins has its reserved part from
// the next call on, one that leaves keeps what it holds but has none reserved.
func TestASharedPoolFollowsItsHosts(t *testing.T) {
	set := NewHosts("a")
	p := Shared(8, set)
	for range 8 {
		if !p.Room("a") {
			t.Fatalf("a alone: no room at %d", p.Running())
		}
		p.Take("a", 1)
	}
	// b joins: its 2 of the reserved half are free as soon as a gives places back.
	set.Set([]string{"a", "b"})
	if p.Room("b") {
		t.Fatal("room for b while every place is taken")
	}
	p.Give("a")
	p.Give("a")
	if p.Room("a") {
		t.Error("a took b's reserved part")
	}
	if !p.Room("b") {
		t.Error("b finds no reserved place")
	}
	if !p.Over("a") || p.Below("a") {
		t.Errorf("a holds %d, over %v", p.Used("a"), p.Over("a"))
	}
	// b leaves: nothing is reserved for it, a may take everything again.
	set.Set([]string{"a"})
	if !p.Room("a") || p.Below("b") {
		t.Error("a leaving set kept a reserved part")
	}
	if !set.Has("a") || set.Has("b") || len(set.List()) != 1 {
		t.Errorf("the set %v", set.List())
	}
	var none *Hosts
	if none.Has("a") || none.List() != nil || !Shared(1, nil).Room("a") {
		t.Error("a nil set")
	}
}
