// SPDX-License-Identifier: MIT

package cotp

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// flushingConn is a stream whose Close flushes to a peer that does not read,
// as a crypto/tls connection's close_notify does: Close returns when the
// deadline set on the stream passes, and without a deadline only after an
// hour of the bubble's clock. It records the deadline in effect when Close
// was called and when Close returned.
type flushingConn struct {
	net.Conn

	mu         sync.Mutex
	deadline   time.Time
	atClose    time.Time
	closedAt   time.Time
	closeCalls int
}

func (f *flushingConn) SetDeadline(t time.Time) error {
	f.mu.Lock()
	f.deadline = t
	f.mu.Unlock()
	return f.Conn.SetDeadline(t)
}

func (f *flushingConn) Close() error {
	f.mu.Lock()
	f.closeCalls++
	dl := f.deadline
	f.atClose = dl
	f.mu.Unlock()
	wait := time.Hour
	if !dl.IsZero() {
		wait = max(time.Until(dl), 0)
	}
	time.Sleep(wait)
	f.mu.Lock()
	f.closedAt = time.Now()
	f.mu.Unlock()
	return f.Conn.Close()
}

func (f *flushingConn) result() (atClose time.Time, closedAt time.Time, calls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.atClose, f.closedAt, f.closeCalls
}

// A failed handshake closes the stream while the handshake's deadline is
// still set: the context's deadline, or the past deadline of a cancelled
// context. A Close that flushes to a peer that does not read then returns by
// that deadline; the stream is closed once, and no reference is left
// allocated. Before, the deadline was cleared first and such a Close waited
// for the peer without a bound.
func TestHandshake_FailedHandshakeClosesUnderItsDeadline(t *testing.T) {
	const bound = time.Second
	dt := func(t *testing.T) []byte { return mustMarshal(t, &DT{EOT: true, UserData: []byte{0x01}}) }
	for _, tc := range []struct {
		name string
		// peer acts on the other end of the stream; cancel ends the
		// handshake's context.
		peer    func(t *testing.T, peer net.Conn, cancel context.CancelFunc)
		run     func(ctx context.Context, conn net.Conn) error
		want    error
		pastDue bool // the context was cancelled: a deadline in the past
	}{
		{"Accept, an unexpected TPDU", func(t *testing.T, peer net.Conn, _ context.CancelFunc) {
			writeTPDU(t, peer, dt(t))
		}, func(ctx context.Context, conn net.Conn) error {
			_, err := Accept(ctx, conn, ServerConfig{MaxTPDULength: 1024})
			return err
		}, ErrUnexpectedTPDU, false},
		{"Accept, cancelled", func(t *testing.T, _ net.Conn, cancel context.CancelFunc) {
			synctest.Wait() // Accept waits for the CR
			cancel()
		}, func(ctx context.Context, conn net.Conn) error {
			_, err := Accept(ctx, conn, ServerConfig{MaxTPDULength: 1024})
			return err
		}, context.Canceled, true},
		{"Connect, an unexpected TPDU", func(t *testing.T, peer net.Conn, _ context.CancelFunc) {
			_ = readPeerCR(t, peer)
			writeTPDU(t, peer, dt(t))
		}, func(ctx context.Context, conn net.Conn) error {
			_, err := Connect(ctx, conn, ClientConfig{MaxTPDULength: 1024})
			return err
		}, ErrUnexpectedTPDU, false},
		{"Connect, cancelled", func(t *testing.T, peer net.Conn, cancel context.CancelFunc) {
			_ = readPeerCR(t, peer)
			synctest.Wait() // Connect waits for the CC
			cancel()
		}, func(ctx context.Context, conn net.Conn) error {
			_, err := Connect(ctx, conn, ClientConfig{MaxTPDULength: 1024})
			return err
		}, context.Canceled, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				held := defaultRefs.Len()
				peer, stream := net.Pipe()
				defer func() { _ = peer.Close() }()
				conn := &flushingConn{Conn: stream}
				ctx, cancel := context.WithTimeout(context.Background(), bound)
				defer cancel()
				deadline, _ := ctx.Deadline()
				go tc.peer(t, peer, cancel)

				start := time.Now()
				err := tc.run(ctx, conn)
				took := time.Since(start)
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				atClose, closedAt, calls := conn.result()
				if calls != 1 {
					t.Errorf("Close called %d times, want 1", calls)
				}
				switch {
				case atClose.IsZero():
					t.Errorf("Close was called with no deadline on the stream: the handshake's deadline was cleared first")
				case tc.pastDue && !atClose.Before(start):
					t.Errorf("deadline at Close = %v, want the past deadline of the cancelled context", atClose)
				case !tc.pastDue && !atClose.Equal(deadline):
					t.Errorf("deadline at Close = %v, want the context's deadline %v", atClose, deadline)
				}
				if took > bound || closedAt.After(deadline) {
					t.Errorf("the handshake returned after %v, Close at %v: want within the context's deadline %v", took, closedAt.Sub(start), bound)
				}
				if n := defaultRefs.Len(); n != held {
					t.Errorf("references held = %d, want %d", n, held)
				}
			})
		})
	}
}
