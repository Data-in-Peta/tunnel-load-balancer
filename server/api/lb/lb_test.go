// Organization: Data in Peta
// Author: Arpana Shrivastva

package lb

import (
	"fmt"
	"math"
	"sync/atomic"
	"testing"
	"time"
)

func backends(weights ...int) []*Backend {
	var out []*Backend
	for i, w := range weights {
		out = append(out, &Backend{ID: fmt.Sprintf("b%d", i), Weight: w, Active: new(atomic.Int64)})
	}
	return out
}

func count(t *testing.T, b *Balancer, alg string, cands []*Backend, n int, key func(int) string) map[string]int {
	t.Helper()
	got := map[string]int{}
	for i := 0; i < n; i++ {
		k := ""
		if key != nil {
			k = key(i)
		}
		got[b.Pick(alg, cands, k, 0).ID]++
	}
	return got
}

func TestRoundRobinEven(t *testing.T) {
	got := count(t, New(), RoundRobin, backends(1, 5, 1), 300, nil)
	for id, n := range got {
		if n != 100 {
			t.Fatalf("%s got %d, want 100", id, n)
		}
	}
}

func TestWeightedRR(t *testing.T) {
	got := count(t, New(), WeightedRR, backends(3, 1), 400, nil)
	if got["b0"] != 300 || got["b1"] != 100 {
		t.Fatalf("got %v, want 300/100", got)
	}
}

func TestLeastConn(t *testing.T) {
	c := backends(1, 1, 1)
	c[0].Active.Store(5)
	c[1].Active.Store(1)
	c[2].Active.Store(3)
	if p := New().Pick(LeastConn, c, "", 0); p.ID != "b1" {
		t.Fatalf("picked %s, want b1", p.ID)
	}
}

func TestWeightedLeastConn(t *testing.T) {
	c := backends(4, 1)
	c[0].Active.Store(6) // load (6+1)/4 = 1.75
	c[1].Active.Store(1) // load (1+1)/1 = 2
	if p := New().Pick(WeightedLeastConn, c, "", 0); p.ID != "b0" {
		t.Fatalf("picked %s, want b0", p.ID)
	}
}

func TestConsistentHashStable(t *testing.T) {
	c := backends(1, 1, 1, 1)
	b := New()
	first := map[string]string{}
	for i := 0; i < 1000; i++ {
		k := fmt.Sprintf("10.0.0.%d", i)
		first[k] = b.Pick(ConsistentHash, c, k, 0).ID
	}
	// Remove b2: only keys that were on b2 may move.
	reduced := []*Backend{c[0], c[1], c[3]}
	for k, was := range first {
		now := b.Pick(ConsistentHash, reduced, k, 0).ID
		if was != "b2" && now != was {
			t.Fatalf("key %s moved from %s to %s", k, was, now)
		}
	}
}

func TestConsistentHashWeights(t *testing.T) {
	got := count(t, New(), ConsistentHash, backends(3, 1), 40000, func(i int) string { return fmt.Sprint(i) })
	ratio := float64(got["b0"]) / float64(got["b1"])
	if math.Abs(ratio-3) > 0.3 {
		t.Fatalf("ratio %.2f, want ~3 (%v)", ratio, got)
	}
}

func TestSlowStart(t *testing.T) {
	c := backends(1, 1)
	c[1].HealthySince = time.Now() // just recovered
	b := New()
	got := map[string]int{}
	for i := 0; i < 1000; i++ {
		got[b.Pick(RoundRobin, c, "", time.Minute).ID]++
	}
	if got["b1"] > 150 {
		t.Fatalf("recovering backend got %d of 1000, want <=~10%%", got["b1"])
	}
}

func TestIPPortModulo(t *testing.T) {
	c := backends(1, 1, 1)
	b := New()
	want := func(key string, n int) int {
		v, _ := IPPortHash(key)
		return int(v % uint64(n))
	}
	if p := b.Pick(IPPortModulo, c, "10.0.0.1:5", 0); p.ID != fmt.Sprintf("b%d", want("10.0.0.1:5", 3)) {
		t.Fatalf("got %s", p.ID)
	}
	// same key, same backend
	first := b.Pick(IPPortModulo, c, "10.0.0.1:5", 0).ID
	for i := 0; i < 10; i++ {
		if b.Pick(IPPortModulo, c, "10.0.0.1:5", 0).ID != first {
			t.Fatal("not stable")
		}
	}
	// a tunnel down: N = 2 and the mapping follows
	two := []*Backend{c[0], c[2]}
	if p := b.Pick(IPPortModulo, two, "10.0.0.1:5", 0); p != two[want("10.0.0.1:5", 2)] {
		t.Fatalf("got %s after shrink", p.ID)
	}
	// even spread for every N, also when the client uses only even ports
	// (Linux connect()) - the old (IP + port) % N reached half of an even N
	for _, n := range []int{2, 3, 4, 20, 97, 98} {
		bs := make([]*Backend, n)
		for i := range bs {
			bs[i] = &Backend{ID: fmt.Sprintf("b%d", i), Weight: 1}
		}
		got := map[string]int{}
		for port := 32768; port < 32768+2*400*n; port += 2 {
			got[b.Pick(IPPortModulo, bs, fmt.Sprintf("192.0.2.9:%d", port), 0).ID]++
		}
		if len(got) != n {
			t.Fatalf("N=%d: only %d instances used with even source ports", n, len(got))
		}
		for id, k := range got {
			if k < 400/2 || k > 400*2 {
				t.Fatalf("N=%d: %s got %d of %d, want about 400", n, id, k, 400*n)
			}
		}
	}
}
