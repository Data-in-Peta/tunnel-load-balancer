// Organization: Data in Peta
// Author: Arpana Shrivastva

package agent

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
)

// LogRing keeps the most recent log lines for the local API (`logs`).
type LogRing struct {
	mu    sync.Mutex
	lines []string
	next  int
	full  bool
}

// NewLogRing keeps n lines.
func NewLogRing(n int) *LogRing { return &LogRing{lines: make([]string, n)} }

func (r *LogRing) add(line string) {
	r.mu.Lock()
	r.lines[r.next] = line
	r.next = (r.next + 1) % len(r.lines)
	if r.next == 0 {
		r.full = true
	}
	r.mu.Unlock()
}

// Tail returns up to n most recent lines, oldest first.
func (r *LogRing) Tail(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var all []string
	if r.full {
		all = append(all, r.lines[r.next:]...)
	}
	all = append(all, r.lines[:r.next]...)
	if n > 0 && n < len(all) {
		all = all[len(all)-n:]
	}
	return all
}

// Wrap returns a handler that writes to next and records JSON lines here.
func (r *LogRing) Wrap(next slog.Handler) slog.Handler {
	return &ringHandler{next: next, ring: r, attrs: nil}
}

type ringHandler struct {
	next  slog.Handler
	ring  *LogRing
	attrs []slog.Attr
	group string
}

// Enabled: the ring keeps Info and above even when the output is quieter.
func (h *ringHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelInfo || h.next.Enabled(ctx, l)
}

func (h *ringHandler) Handle(ctx context.Context, r slog.Record) error {
	var buf bytes.Buffer
	jh := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	var hh slog.Handler = jh.WithAttrs(h.attrs)
	if h.group != "" {
		hh = hh.WithGroup(h.group)
	}
	hh.Handle(ctx, r)
	h.ring.add(string(bytes.TrimSpace(buf.Bytes())))
	if !h.next.Enabled(ctx, r.Level) {
		return nil
	}
	return h.next.Handle(ctx, r)
}

func (h *ringHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return &ringHandler{next: h.next.WithAttrs(as), ring: h.ring, attrs: append(append([]slog.Attr{}, h.attrs...), as...), group: h.group}
}

func (h *ringHandler) WithGroup(name string) slog.Handler {
	return &ringHandler{next: h.next.WithGroup(name), ring: h.ring, attrs: h.attrs, group: name}
}
