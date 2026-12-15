// Organization: Data in Peta
// Author: Arpana Shrivastva

// Package lb implements the proxy engine's load-balancing algorithms.
//
// The caller filters out disconnected, unhealthy, draining and over-limit
// instances first; a Balancer only chooses among eligible backends. On a
// failed stream open the caller retries with the failed backend excluded.
package lb

import (
	"encoding/binary"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Algorithms.
const (
	RoundRobin        = "round-robin"
	WeightedRR        = "weighted-round-robin"
	LeastConn         = "least-connections"
	WeightedLeastConn = "weighted-least-connections"
	ConsistentHash    = "consistent-hash"
	Random            = "random"
	PowerOfTwo        = "p2c"
	// IPPortModulo picks index hash(source IP:port, destination IP:port)
	// % N among the N eligible instances of the service (tunnel up,
	// healthy, not draining), in a stable order. key is FlowKey(src, dst)
	// or a bare "ip:port". The values are hashed (IPPortHash), not added:
	// Linux clients use only even source ports for connect(), so a plain
	// (IP + port) % N reached only half of the instances whenever N was
	// even. It is per connection: every request of one HTTP keep-alive
	// connection reaches the same instance.
	IPPortModulo = "ip-port-modulo"
)

// Algorithms lists the valid algorithm names.
var Algorithms = []string{IPPortModulo, RoundRobin, WeightedRR, LeastConn, WeightedLeastConn, ConsistentHash, Random, PowerOfTwo}

// Valid reports whether name is a known algorithm.
func Valid(name string) bool {
	for _, a := range Algorithms {
		if a == name {
			return true
		}
	}
	return false
}

// Backend is the balancer's view of one service instance.
type Backend struct {
	ID     string
	Weight int
	// Active counts in-flight connections/requests; owned by the caller.
	Active *atomic.Int64
	// HealthySince starts the slow-start ramp.
	HealthySince time.Time
}

// Balancer keeps per-service algorithm state.
type Balancer struct {
	mu      sync.Mutex
	rr      atomic.Uint64
	current map[string]float64 // smooth WRR state
}

// New returns an empty balancer.
func New() *Balancer { return &Balancer{current: map[string]float64{}} }

// Pick chooses a backend. key is the affinity key for consistent-hash (may
// be empty for other algorithms). slowStart ramps the weight of recently
// recovered backends (0 disables).
func (b *Balancer) Pick(alg string, cands []*Backend, key string, slowStart time.Duration) *Backend {
	switch len(cands) {
	case 0:
		return nil
	case 1:
		return cands[0]
	}
	now := time.Now()
	w := func(c *Backend) float64 { return effWeight(c, slowStart, now) }
	switch alg {
	case IPPortModulo:
		if v, ok := IPPortHash(key); ok {
			return cands[v%uint64(len(cands))]
		}
		return b.roundRobin(cands)
	case WeightedRR:
		return b.smoothWRR(cands, w)
	case LeastConn:
		return b.least(cands, func(*Backend) float64 { return 1 })
	case WeightedLeastConn:
		return b.least(cands, w)
	case ConsistentHash:
		if key == "" {
			return b.roundRobin(cands)
		}
		return rendezvous(cands, key, w)
	case Random:
		return weightedRandom(cands, w)
	case PowerOfTwo:
		i := rand.IntN(len(cands))
		j := rand.IntN(len(cands) - 1)
		if j >= i {
			j++
		}
		a, c := cands[i], cands[j]
		if load(a, w) <= load(c, w) {
			return a
		}
		return c
	default:
		if slowStart > 0 {
			// Plain round robin ignores weights; during slow start fall back
			// to smooth WRR so a recovering backend is ramped.
			for _, c := range cands {
				if !c.HealthySince.IsZero() && now.Sub(c.HealthySince) < slowStart {
					return b.smoothWRR(cands, w)
				}
			}
		}
		return b.roundRobin(cands)
	}
}

func (b *Balancer) roundRobin(cands []*Backend) *Backend {
	n := b.rr.Add(1) - 1
	return cands[n%uint64(len(cands))]
}

// smoothWRR is nginx's smooth weighted round robin.
func (b *Balancer) smoothWRR(cands []*Backend, w func(*Backend) float64) *Backend {
	b.mu.Lock()
	defer b.mu.Unlock()
	var total float64
	var best *Backend
	seen := make(map[string]bool, len(cands))
	for _, c := range cands {
		ew := w(c)
		total += ew
		b.current[c.ID] += ew
		seen[c.ID] = true
		if best == nil || b.current[c.ID] > b.current[best.ID] {
			best = c
		}
	}
	b.current[best.ID] -= total
	for id := range b.current {
		if !seen[id] {
			delete(b.current, id)
		}
	}
	return best
}

func (b *Balancer) least(cands []*Backend, w func(*Backend) float64) *Backend {
	// Start at a rotating offset so ties are spread.
	off := int(b.rr.Add(1) % uint64(len(cands)))
	var best *Backend
	bestLoad := math.Inf(1)
	for i := range cands {
		c := cands[(off+i)%len(cands)]
		if l := load(c, w); l < bestLoad {
			best, bestLoad = c, l
		}
	}
	return best
}

func load(c *Backend, w func(*Backend) float64) float64 {
	var a int64
	if c.Active != nil {
		a = c.Active.Load()
	}
	return float64(a+1) / w(c)
}

// rendezvous is weighted highest-random-weight hashing: stable per key, and
// when a backend disappears only its keys move.
func rendezvous(cands []*Backend, key string, w func(*Backend) float64) *Backend {
	var best *Backend
	bestScore := math.Inf(-1)
	for _, c := range cands {
		h := fnv.New64a()
		h.Write([]byte(c.ID))
		h.Write([]byte{0})
		h.Write([]byte(key))
		// map to (0,1)
		u := (float64(mix64(h.Sum64())>>11) + 0.5) / float64(uint64(1)<<53)
		score := -w(c) / math.Log(u)
		if score > bestScore {
			best, bestScore = c, score
		}
	}
	return best
}

func weightedRandom(cands []*Backend, w func(*Backend) float64) *Backend {
	var total float64
	for _, c := range cands {
		total += w(c)
	}
	r := rand.Float64() * total
	for _, c := range cands {
		r -= w(c)
		if r < 0 {
			return c
		}
	}
	return cands[len(cands)-1]
}

func effWeight(c *Backend, slowStart time.Duration, now time.Time) float64 {
	wt := float64(c.Weight)
	if wt <= 0 {
		wt = 1
	}
	if slowStart > 0 && !c.HealthySince.IsZero() {
		if age := now.Sub(c.HealthySince); age < slowStart {
			f := float64(age) / float64(slowStart)
			if f < 0.1 {
				f = 0.1
			}
			wt *= f
		}
	}
	return wt
}

// FlowKey is the ip-port-modulo key of one connection: source and
// destination IP:port.
func FlowKey(src, dst string) string {
	if dst == "" {
		return src
	}
	return src + ">" + dst
}

// IPPortHash maps "ip:port" (or FlowKey "src>dst") to a well-mixed 64-bit value (IPv4 as a 32-bit
// integer, IPv6 folded to 64 bits, then mixed with the port): the same pair
// always gives the same value, and neighbouring or same-parity ports spread
// evenly over any number of instances.
func IPPortHash(key string) (uint64, bool) {
	if src, dst, ok := strings.Cut(key, ">"); ok {
		a, ok1 := IPPortHash(src)
		b, ok2 := IPPortHash(dst)
		if !ok1 || !ok2 {
			return 0, false
		}
		return mix64(a ^ mix64(b+0x632be59bd9b4e019)), true
	}
	ap, err := netip.ParseAddrPort(key)
	if err != nil {
		return 0, false
	}
	ip := ap.Addr().Unmap()
	var v uint64
	if ip.Is4() {
		b := ip.As4()
		v = uint64(binary.BigEndian.Uint32(b[:]))
	} else {
		b := ip.As16()
		v = binary.BigEndian.Uint64(b[:8]) ^ binary.BigEndian.Uint64(b[8:])
	}
	return mix64(v ^ mix64(uint64(ap.Port())+0x9e3779b97f4a7c15)), true
}

// mix64 is the splitmix64 finalizer; FNV alone leaves similar keys correlated.
func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}
