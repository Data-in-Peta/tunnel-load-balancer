// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

import (
	"net"
	"sort"
	"strings"
)

// The Security dashboard: what the audit trail says, in one call. Most
// events are agents coming and going (tunnel.*, service.register); the
// summary keeps those apart from changes made by people and from automatic
// approvals, so the charts answer "who changed what", "what was refused,
// from where" and "which agents are unstable".

// AuditTotals are the headline numbers of the window.
type AuditTotals struct {
	Events       int64 `json:"events"`
	Changes      int64 `json:"changes"`       // by people and automatic approvals (not sign-ins)
	Denied       int64 `json:"denied"`        // any event whose result is not ok
	Logins       int64 `json:"logins"`        // successful sign-ins
	FailedLogins int64 `json:"failed_logins"` // refused sign-ins
	Connects     int64 `json:"connects"`      // agent tunnels opened
	Disconnects  int64 `json:"disconnects"`   // agent tunnels closed
	Actors       int64 `json:"actors"`
	SourceIPs    int64 `json:"source_ips"`
}

// AuditBucket is one time bucket.
type AuditBucket struct {
	TS          int64 `json:"ts"`
	Changes     int64 `json:"changes"`
	Denied      int64 `json:"denied"`
	Logins      int64 `json:"logins"`
	Connects    int64 `json:"connects"`
	Disconnects int64 `json:"disconnects"`
}

// AuditGroup is one key of a top-N breakdown.
type AuditGroup struct {
	Key    string `json:"key"`
	Count  int64  `json:"count"`
	Denied int64  `json:"denied"`
}

// AuditSummary is the answer of /tlb_api/v1/audit/summary.
type AuditSummary struct {
	Step           int64         `json:"step"`
	Since          int64         `json:"since"`
	Truncated      bool          `json:"truncated"` // more events than were read; totals are a lower bound
	Totals         AuditTotals   `json:"totals"`
	Series         []AuditBucket `json:"series"`
	ByActorKind    []AuditGroup  `json:"by_actor_kind"`    // person / automatic / agent
	ByChange       []AuditGroup  `json:"by_change"`        // top changed things (action)
	ByUser         []AuditGroup  `json:"by_user"`          // top people making changes
	ByDeniedAction []AuditGroup  `json:"by_denied_action"` // what was refused
	ByDeniedSource []AuditGroup  `json:"by_denied_source"` // refused from where
	ByReconnects   []AuditGroup  `json:"by_reconnects"`    // agents opening the most tunnels
	RecentDenied   []AuditEvent  `json:"recent_denied"`
	RecentChanges  []AuditEvent  `json:"recent_changes"`
}

// ActorKind sorts an actor into person, automatic or agent.
func ActorKind(actor string) string {
	switch {
	case strings.HasPrefix(actor, "agent:"):
		return "agent"
	case actor == "auto" || actor == "system" || actor == "" || strings.HasPrefix(actor, "auto:") || strings.HasPrefix(actor, "system:"):
		return "automatic"
	default:
		return "person"
	}
}

// IsChange: a change made by a person or automatically (agents' own session
// events and sign-ins are not changes).
func IsChange(e *AuditEvent) bool {
	return ActorKind(e.Actor) != "agent" && !strings.HasPrefix(e.Action, "auth.") && e.Action != "api.denied"
}

// SummarizeAudit builds the summary from events (any order) between since
// and now, in buckets of step seconds. top bounds every breakdown.
func SummarizeAudit(evs []AuditEvent, since, now, step int64, top int) *AuditSummary {
	if step <= 0 {
		step = 60
	}
	start := since - since%step
	n := int((now-start)/step) + 1
	out := &AuditSummary{Step: step, Since: since, Series: make([]AuditBucket, n)}
	for i := range out.Series {
		out.Series[i].TS = start + int64(i)*step
	}
	kinds, changes, users := map[string]*AuditGroup{}, map[string]*AuditGroup{}, map[string]*AuditGroup{}
	deniedAct, deniedSrc, reconn := map[string]*AuditGroup{}, map[string]*AuditGroup{}, map[string]*AuditGroup{}
	actors, ips := map[string]bool{}, map[string]bool{}
	add := func(m map[string]*AuditGroup, k string, denied bool) {
		g := m[k]
		if g == nil {
			g = &AuditGroup{Key: k}
			m[k] = g
		}
		g.Count++
		if denied {
			g.Denied++
		}
	}
	sorted := append([]AuditEvent(nil), evs...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].TS > sorted[j].TS })
	t := &out.Totals
	for i := range sorted {
		e := &sorted[i]
		if e.TS < since || e.TS > now {
			continue
		}
		b := &out.Series[min(n-1, max(0, int((e.TS-start)/step)))]
		denied := failedResult(e.Result)
		t.Events++
		actors[e.Actor] = true
		if e.SourceIP != "" {
			ip := e.SourceIP
			if h, _, err := net.SplitHostPort(ip); err == nil {
				ip = h
			}
			ips[ip] = true
		}
		add(kinds, ActorKind(e.Actor), denied)
		if denied {
			t.Denied++
			b.Denied++
			add(deniedAct, e.Action, true)
			src := e.SourceIP
			if h, _, err := net.SplitHostPort(src); err == nil {
				src = h // agent events carry ip:port; group by address
			}
			if src == "" {
				src = "(unknown)"
			}
			add(deniedSrc, src, true)
			if len(out.RecentDenied) < top {
				out.RecentDenied = append(out.RecentDenied, *e)
			}
		}
		switch {
		case e.Action == "auth.login" && !denied:
			t.Logins++
			b.Logins++
		case e.Action == "auth.login":
			t.FailedLogins++
		case e.Action == "tunnel.connect" && !denied:
			t.Connects++
			b.Connects++
			add(reconn, strings.TrimPrefix(e.Actor, "agent:"), false)
		case e.Action == "tunnel.disconnect":
			t.Disconnects++
			b.Disconnects++
		}
		if IsChange(e) {
			t.Changes++
			b.Changes++
			add(changes, e.Action, denied)
			if ActorKind(e.Actor) == "person" {
				add(users, e.Actor, denied)
			}
			if len(out.RecentChanges) < top {
				out.RecentChanges = append(out.RecentChanges, *e)
			}
		}
	}
	t.Actors, t.SourceIPs = int64(len(actors)), int64(len(ips))
	topOf := func(m map[string]*AuditGroup, byDenied bool) []AuditGroup {
		l := make([]AuditGroup, 0, len(m))
		for _, g := range m {
			l = append(l, *g)
		}
		sort.Slice(l, func(i, j int) bool {
			a, b := l[i].Count, l[j].Count
			if byDenied {
				a, b = l[i].Denied, l[j].Denied
			}
			if a != b {
				return a > b
			}
			return l[i].Key < l[j].Key
		})
		if len(l) > top {
			l = l[:top]
		}
		return l
	}
	out.ByActorKind = topOf(kinds, false)
	out.ByChange = topOf(changes, false)
	out.ByUser = topOf(users, false)
	out.ByDeniedAction = topOf(deniedAct, true)
	out.ByDeniedSource = topOf(deniedSrc, true)
	out.ByReconnects = topOf(reconn, false)
	if out.RecentDenied == nil {
		out.RecentDenied = []AuditEvent{}
	}
	if out.RecentChanges == nil {
		out.RecentChanges = []AuditEvent{}
	}
	return out
}
