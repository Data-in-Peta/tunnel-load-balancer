// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

import "testing"

func TestSummarizeAudit(t *testing.T) {
	now := int64(10_000)
	evs := []AuditEvent{
		{TS: 9_000, Actor: "admin", Action: "client.create", SourceIP: "10.0.0.1", Result: "ok"},
		{TS: 9_100, Actor: "admin", Action: "auth.login", SourceIP: "10.0.0.1", Result: "ok"},
		{TS: 9_200, Actor: "eve", Action: "auth.login", SourceIP: "203.0.113.9", Result: "denied"},
		{TS: 9_300, Actor: "auto", Action: "request.approve", Result: "ok"},
		{TS: 9_400, Actor: "agent:a1", Action: "tunnel.connect", SourceIP: "198.51.100.1", Result: "ok"},
		{TS: 9_450, Actor: "agent:a1", Action: "tunnel.connect", SourceIP: "198.51.100.1", Result: "ok"},
		{TS: 9_500, Actor: "agent:a1", Action: "tunnel.disconnect", SourceIP: "198.51.100.1", Result: "ok"},
		{TS: 9_600, Actor: "agent:a2", Action: "tunnel.connect", SourceIP: "198.51.100.2:40001", Result: "denied"},
		{TS: 100, Actor: "admin", Action: "client.delete", Result: "ok"}, // before the window
	}
	s := SummarizeAudit(evs, 8_000, now, 600, 10)
	tt := s.Totals
	if tt.Events != 8 || tt.Changes != 2 || tt.Denied != 2 || tt.Logins != 1 || tt.FailedLogins != 1 || tt.Connects != 2 || tt.Disconnects != 1 {
		t.Fatalf("totals %+v", tt)
	}
	kinds := map[string]int64{}
	for _, g := range s.ByActorKind {
		kinds[g.Key] = g.Count
	}
	if kinds["person"] != 3 || kinds["automatic"] != 1 || kinds["agent"] != 4 {
		t.Fatalf("by actor kind %v", kinds)
	}
	if len(s.ByReconnects) != 1 || s.ByReconnects[0].Key != "a1" || s.ByReconnects[0].Count != 2 {
		t.Fatalf("reconnects %+v", s.ByReconnects)
	}
	if len(s.ByDeniedSource) != 2 || s.ByDeniedSource[0].Key != "198.51.100.2" && s.ByDeniedSource[1].Key != "198.51.100.2" || len(s.RecentDenied) != 2 || s.RecentDenied[0].TS != 9_600 {
		t.Fatalf("denied %+v / %+v", s.ByDeniedSource, s.RecentDenied)
	}
	if len(s.ByUser) != 1 || s.ByUser[0].Key != "admin" || len(s.RecentChanges) != 2 {
		t.Fatalf("changes by user %+v, recent %d", s.ByUser, len(s.RecentChanges))
	}
	var sum int64
	for _, b := range s.Series {
		sum += b.Changes
	}
	if sum != 2 || s.Series[0].TS > 8_000 {
		t.Fatalf("series: %d changes, first bucket %d", sum, s.Series[0].TS)
	}
}
