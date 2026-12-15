// Organization: Data in Peta
// Author: Arpana Shrivastva

package logdb

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// writer is the batching queue shared by both back ends. flushTable writes
// one batch of rows of one table; on error the batch is kept for a retry.
type writer struct {
	log        *slog.Logger
	max        int
	flushTable func(ctx context.Context, table string, rows []any) error

	mu     sync.Mutex
	queues map[string][]any
	queued int
	kick   chan struct{}

	dropped   atomic.Int64
	written   atomic.Int64
	healthy   atomic.Bool
	lastErrMu sync.Mutex
	lastErr   string
	done      chan struct{}
	stopped   chan struct{}
	closeOnce sync.Once
}

func newWriter(log *slog.Logger, max int, flush func(context.Context, string, []any) error) *writer {
	w := &writer{log: log, max: max, flushTable: flush, queues: map[string][]any{}, kick: make(chan struct{}, 1),
		done: make(chan struct{}), stopped: make(chan struct{})}
	w.healthy.Store(true)
	go w.run()
	return w
}

// Insert queues one row; it never blocks.
func (w *writer) Insert(table string, row any) {
	w.mu.Lock()
	if w.queued >= w.max {
		w.mu.Unlock()
		w.dropped.Add(1)
		b, _ := json.Marshal(row)
		// Last resort: keep the record in the journal.
		w.log.Warn("log queue full, record kept in the journal only", "table", table, "record", json.RawMessage(b))
		return
	}
	w.queues[table] = append(w.queues[table], row)
	w.queued++
	n := len(w.queues[table])
	w.mu.Unlock()
	if n >= 5000 {
		select {
		case w.kick <- struct{}{}:
		default:
		}
	}
}

func (w *writer) run() {
	defer close(w.stopped)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	backoff := time.Duration(0)
	for {
		select {
		case <-w.done:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			w.flush(ctx)
			cancel()
			return
		case <-t.C:
		case <-w.kick:
		}
		if backoff > 0 {
			select {
			case <-w.done:
				continue
			case <-time.After(backoff):
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := w.flush(ctx)
		cancel()
		if err != nil {
			if w.healthy.Swap(false) {
				w.log.Error("log store unavailable, queueing records", "err", err)
			}
			w.lastErrMu.Lock()
			w.lastErr = err.Error()
			w.lastErrMu.Unlock()
			if backoff < 30*time.Second {
				backoff = backoff*2 + time.Second
			}
			continue
		}
		if !w.healthy.Swap(true) {
			w.log.Info("log store available again")
		}
		backoff = 0
	}
}

// flush writes every queued batch; failed batches go back to the queue.
func (w *writer) flush(ctx context.Context) error {
	w.mu.Lock()
	batches := w.queues
	w.queues = map[string][]any{}
	w.mu.Unlock()
	var firstErr error
	for table, rows := range batches {
		for len(rows) > 0 {
			n := min(len(rows), 20000)
			if err := w.flushTable(ctx, table, rows[:n]); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				w.mu.Lock()
				w.queues[table] = append(rows, w.queues[table]...)
				w.mu.Unlock()
				break
			}
			w.mu.Lock()
			w.queued -= n
			w.mu.Unlock()
			w.written.Add(int64(n))
			rows = rows[n:]
		}
	}
	return firstErr
}

func (w *writer) status() Status {
	w.mu.Lock()
	q := w.queued
	w.mu.Unlock()
	w.lastErrMu.Lock()
	le := w.lastErr
	w.lastErrMu.Unlock()
	return Status{Healthy: w.healthy.Load(), Queued: q, Written: w.written.Load(), Dropped: w.dropped.Load(), LastErr: le}
}

// close flushes and stops the writer.
func (w *writer) close() {
	w.closeOnce.Do(func() { close(w.done) })
	<-w.stopped
}
