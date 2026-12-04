// SPDX-License-Identifier: MIT

package cotp

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otfabric/go-tpkt"
)

// Callback isolation rows (otfabric/engineering standards/concurrency.md, C1
// to C12) for the application code go-cotp calls: ServerConfig.OnConnect
// and the methods of the caller's stream. TESTING.md lists every row with
// its tests and the reason for each row that does not apply.

// bound only safeguards a wait that would otherwise hang the test binary.
const bound = 5 * time.Second

// noDeadlineConn ignores deadlines, as a wrapper that does not forward
// them would: only go-cotp's own context checks can then stop a handshake.
type noDeadlineConn struct{ net.Conn }

func (noDeadlineConn) SetDeadline(time.Time) error      { return nil }
func (noDeadlineConn) SetReadDeadline(time.Time) error  { return nil }
func (noDeadlineConn) SetWriteDeadline(time.Time) error { return nil }

// peerHandshake sends a CR on peer and reports what came back: a TPDU, or
// the error that ended the read (io.EOF when the stream was closed).
func peerHandshake(t *testing.T, peer net.Conn) <-chan error {
	t.Helper()
	got := make(chan error, 1)
	go func() {
		writePeerCR(t, peer, &CR{SourceRef: 9, TPDUSize: new(uint8(0x0A))})
		tr, err := tpkt.NewReader(peer, tpkt.ReaderConfig{})
		if err != nil {
			got <- err
			return
		}
		payload, err := tr.ReadPacket()
		if err != nil {
			got <- err
			return
		}
		d, err := Decode(payload)
		if err != nil {
			got <- err
			return
		}
		got <- errors.New("the peer received a " + d.Type.String())
	}()
	return got
}

// peerResult waits for what peerHandshake saw, within bound.
func peerResult(t *testing.T, got <-chan error) error {
	t.Helper()
	select {
	case err := <-got:
		return err
	case <-time.After(bound):
		return errors.New("the peer read neither a response nor the end of the stream: the stream was left open")
	}
}

// C7 (COTP-1): an OnConnect decision that returns after the context of
// Accept ended is not applied. The stream ignores deadlines, so nothing but
// Accept's own check stands between the late decision and the CC.
func TestAccept_LateDecisionIsNotApplied(t *testing.T) {
	t.Run("cancelled", func(t *testing.T) {
		held := defaultRefs.Len()
		peer, stream := net.Pipe()
		defer func() { _ = peer.Close() }()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		got := peerHandshake(t, peer)
		conn, err := Accept(ctx, noDeadlineConn{stream}, ServerConfig{
			MaxTPDULength: 1024,
			OnConnect: func(context.Context, ConnectIndication) (AcceptDecision, error) {
				cancel() // the server shuts down while the decision is made
				return AcceptDecision{Action: ConnectAccept}, nil
			},
		})
		if conn != nil {
			_ = conn.Close()
		}
		if perr := peerResult(t, got); !errors.Is(perr, io.EOF) {
			t.Errorf("peer: %v, want the stream closed without a response", perr)
		}
		assertHandshakeEnded(t, "Accept", handshakeResult{conn, err}, held, nil, ErrClosed, context.Canceled)
	})
	t.Run("deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			held := defaultRefs.Len()
			peer, stream := net.Pipe()
			defer func() { _ = peer.Close() }()
			const deadline = time.Second
			ctx, cancel := context.WithTimeout(context.Background(), deadline)
			defer cancel()
			got := peerHandshake(t, peer)
			conn, err := Accept(ctx, noDeadlineConn{stream}, ServerConfig{
				MaxTPDULength: 1024,
				OnConnect: func(context.Context, ConnectIndication) (AcceptDecision, error) {
					time.Sleep(2 * deadline) // the bubble's clock
					return AcceptDecision{Action: ConnectAccept}, nil
				},
			})
			if conn != nil {
				_ = conn.Close()
			}
			if perr := peerResult(t, got); !errors.Is(perr, io.EOF) {
				t.Errorf("peer: %v, want the stream closed without a response", perr)
			}
			assertHandshakeEnded(t, "Accept", handshakeResult{conn, err}, held, nil, ErrClosed, context.DeadlineExceeded)
		})
	})
}

// C10 (COTP-3): a panic in OnConnect reaches the caller of Accept unchanged,
// after the stream was closed; no reference is left allocated.
func TestAccept_OnConnectPanicClosesStream(t *testing.T) {
	held := defaultRefs.Len()
	peer, stream := net.Pipe()
	defer func() { _ = peer.Close() }()
	got := peerHandshake(t, peer)
	type boom struct{}
	recovered := make(chan any, 1)
	go func() {
		defer func() { recovered <- recover() }()
		_, _ = Accept(context.Background(), stream, ServerConfig{
			MaxTPDULength: 1024,
			OnConnect: func(context.Context, ConnectIndication) (AcceptDecision, error) {
				panic(boom{})
			},
		})
	}()
	if v := <-recovered; v != (boom{}) {
		t.Fatalf("recovered %v, want the callback's panic value", v)
	}
	if perr := peerResult(t, got); !errors.Is(perr, io.EOF) {
		t.Errorf("peer: %v, want the stream closed without a response", perr)
	}
	if n := defaultRefs.Len(); n != held {
		t.Errorf("%d references held, %d before", n, held)
	}
}

// C10 (COTP-3): runtime.Goexit in OnConnect ends the goroutine of Accept,
// which does not return; the stream is closed and no reference is left.
func TestAccept_OnConnectGoexitClosesStream(t *testing.T) {
	held := defaultRefs.Len()
	peer, stream := net.Pipe()
	defer func() { _ = peer.Close() }()
	got := peerHandshake(t, peer)
	var returned atomic.Bool
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_, _ = Accept(context.Background(), stream, ServerConfig{
			MaxTPDULength: 1024,
			OnConnect: func(context.Context, ConnectIndication) (AcceptDecision, error) {
				runtime.Goexit()
				return AcceptDecision{}, nil
			},
		})
		returned.Store(true)
	}()
	<-ended
	if returned.Load() {
		t.Fatal("Accept returned after its OnConnect called runtime.Goexit")
	}
	if perr := peerResult(t, got); !errors.Is(perr, io.EOF) {
		t.Errorf("peer: %v, want the stream closed without a response", perr)
	}
	if n := defaultRefs.Len(); n != held {
		t.Errorf("%d references held, %d before", n, held)
	}
}

// hookConn is a stream whose Close and SetReadDeadline run test code.
type hookConn struct {
	net.Conn
	onClose        func()
	onReadDeadline func()
}

func (h *hookConn) Close() error {
	if h.onClose != nil {
		h.onClose()
	}
	return h.Conn.Close()
}

func (h *hookConn) SetReadDeadline(t time.Time) error {
	if h.onReadDeadline != nil {
		h.onReadDeadline()
	}
	return h.Conn.SetReadDeadline(t)
}

// pairOver establishes a connection whose server end runs over srvStream
// and whose client end runs over cliStream.
func pairOver(t *testing.T, srvStream, cliStream net.Conn) (cli, srv *Conn) {
	t.Helper()
	res := make(chan handshakeResult, 1)
	go func() {
		c, err := Accept(context.Background(), srvStream, ServerConfig{MaxTPDULength: 1024})
		res <- handshakeResult{c, err}
	}()
	cli, err := Connect(context.Background(), cliStream, ClientConfig{MaxTPDULength: 1024})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	r := <-res
	if r.err != nil {
		t.Fatalf("Accept: %v", r.err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli, r.conn
}

// C10 (COTP-2): a stream whose Close panics. The panic reaches the caller of
// Close, the local reference is released all the same, and later calls
// return the terminal error instead of calling the stream again.
func TestConn_PanickingStreamCloseReleasesReference(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	type boom struct{}
	var closes atomic.Int32
	stream := &hookConn{Conn: a, onClose: func() {
		if closes.Add(1) == 1 {
			panic(boom{})
		}
	}}
	_, srv := pairOver(t, stream, b)
	ref := srv.Negotiated().LocalRef
	if !defaultRefs.Active(ref) {
		t.Fatalf("reference %d not active on an open connection", ref)
	}

	func() {
		defer func() {
			if v := recover(); v != (boom{}) {
				t.Fatalf("recovered %v, want the stream's panic value", v)
			}
		}()
		_ = srv.Close()
	}()

	if defaultRefs.Active(ref) {
		t.Errorf("reference %d still allocated after the stream's Close panicked", ref)
	}
	if err := srv.Close(); !errors.Is(err, ErrClosed) {
		t.Errorf("second Close = %v, want ErrClosed", err)
	}
	if _, err := srv.ReadTSDU(context.Background()); !errors.Is(err, ErrClosed) {
		t.Errorf("ReadTSDU after Close = %v, want ErrClosed", err)
	}
	if n := closes.Load(); n != 1 {
		t.Errorf("the stream's Close ran %d times, want once", n)
	}
}

// C4 (COTP-2): a stream whose Close blocks, as documented on Conn.Close: a
// second Close returns only after it, while ReadTSDU and WriteTSDU fail at
// once. A goroutine blocked in sync.Once is not durably blocked for
// testing/synctest, so the order is recorded instead of observed.
func TestConn_BlockingStreamCloseHoldsOnlyClose(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	entered, release := make(chan struct{}), make(chan struct{})
	var once, released atomic.Bool
	stream := &hookConn{Conn: a, onClose: func() {
		if once.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
	}}
	_, srv := pairOver(t, stream, b)

	type closeResult struct {
		err   error
		after bool // returned after the stream's Close was released
	}
	first, second := make(chan closeResult, 1), make(chan closeResult, 1)
	go func() { err := srv.Close(); first <- closeResult{err, released.Load()} }()
	<-entered
	secondStarted := make(chan struct{})
	go func() {
		close(secondStarted)
		err := srv.Close()
		second <- closeResult{err, released.Load()}
	}()
	<-secondStarted
	if _, err := srv.ReadTSDU(context.Background()); !errors.Is(err, ErrClosed) {
		t.Errorf("ReadTSDU while the stream's Close blocks = %v, want ErrClosed", err)
	}
	if err := srv.WriteTSDU(context.Background(), []byte{1}); !errors.Is(err, ErrClosed) {
		t.Errorf("WriteTSDU while the stream's Close blocks = %v, want ErrClosed", err)
	}
	released.Store(true)
	close(release)
	for i, ch := range []chan closeResult{first, second} {
		select {
		case r := <-ch:
			if !errors.Is(r.err, ErrClosed) || !r.after {
				t.Errorf("Close %d = %v, returned after the stream's Close: %v; want ErrClosed, true", i+1, r.err, r.after)
			}
		case <-time.After(bound):
			t.Fatalf("Close %d did not return within %v after the stream's Close returned", i+1, bound)
		}
	}
}

// C10: a read deadline setter that panics once leaves no lock held. The
// panic reaches the caller of ReadTSDU unchanged and the Conn stays open;
// a second ReadTSDU with a short context returns within its bound, and the
// write direction and Close are unaffected.
func TestConn_PanickingDeadlineSetterLeavesNoLockHeld(t *testing.T) {
	a, b := net.Pipe()
	type boom struct{}
	var armed atomic.Bool
	stream := &hookConn{Conn: a, onReadDeadline: func() {
		if armed.CompareAndSwap(true, false) {
			panic(boom{})
		}
	}}
	cli, srv := pairOver(t, stream, b)
	armed.Store(true)

	func() {
		defer func() {
			if v := recover(); v != (boom{}) {
				t.Fatalf("recovered %v, want the setter's panic value", v)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		_, _ = srv.ReadTSDU(ctx)
	}()

	// The read direction: a second read ends at its own short context.
	const short = 50 * time.Millisecond
	readErr := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), short)
		defer cancel()
		_, err := srv.ReadTSDU(ctx)
		readErr <- err
	}()
	select {
	case err := <-readErr:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("second ReadTSDU = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(bound):
		t.Fatalf("a second ReadTSDU with a %v context did not return within %v: a lock is held", short, bound)
	}

	// The write direction still carries data, and the read direction too.
	exchange(t, srv, cli, []byte("after the setter panicked"))
	exchange(t, cli, srv, []byte("and back"))

	// Close is not held either.
	closed := make(chan error, 1)
	go func() { closed <- srv.Close() }()
	select {
	case err := <-closed:
		if !errors.Is(err, ErrClosed) {
			t.Errorf("Close = %v, want ErrClosed", err)
		}
	case <-time.After(bound):
		t.Fatalf("Close did not return within %v", bound)
	}
}
