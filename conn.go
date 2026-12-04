// SPDX-License-Identifier: MIT

package cotp

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-tpkt"
)

// connState is uint32 so that it round-trips through Conn.state
// (atomic.Uint32) without a narrowing conversion.
type connState uint32

const (
	stateConnecting connState = iota
	stateAccepting
	stateOpen
	stateClosing
	stateClosed
	stateAborted
)

type terminalKind uint8

const (
	terminalNone terminalKind = iota
	terminalClosed
	terminalAborted
)

// Conn is an established Class 0 (TP0) COTP connection over a stream.
//
// A Conn comes from Connect or Accept. The zero value is not a connection:
// its ReadTSDU and WriteTSDU return ErrClosed at once, and its Close returns
// ErrClosed.
type Conn struct {
	raw    net.Conn
	reader *tpkt.Reader
	writer *tpkt.Writer

	// readMu and writeMu serialize each direction for a whole TSDU, so
	// segments of different TSDUs never interleave. They are channel locks
	// so that a caller queued behind a long transfer still honours its ctx.
	readMu  opLock
	writeMu opLock

	// segBuf holds the DT segment being written, so WriteTSDU builds each
	// segment of at most segBufKeepLength octets without an allocation.
	// Guarded by writeMu. Its capacity never exceeds segBufKeepLength.
	segBuf []byte

	// readDeadline and writeDeadline apply a TSDU operation's context to
	// its own direction only.
	readDeadline  *directionDeadline
	writeDeadline *directionDeadline

	// metered counts octets per direction; nil when raw is not a
	// *meteredConn (some unit tests), in which case progress is unknown.
	metered *meteredConn

	// writeTimeoutTerminal is set when the stream under metered is a
	// *tls.Conn. crypto/tls fails every write after one that timed out
	// (tls.Conn.SetWriteDeadline), and its octet count is of plaintext, not
	// of the octets on the stream, so a write that timed out cannot be
	// resumed whatever was counted.
	writeTimeoutTerminal bool

	negotiated NegotiatedParameters
	maxTSDU    int
	profile    SizeProfile

	localRef uint16
	refs     *referenceAllocator

	state atomic.Uint32 // connState

	termOnce sync.Once
	termKind terminalKind
	termErr  error
	termMu   sync.Mutex // protects termKind/termErr reads after Once

	refOnce sync.Once
}

var defaultRefs = newReferenceAllocator()

func newOpenConn(
	raw net.Conn,
	reader *tpkt.Reader,
	writer *tpkt.Writer,
	neg NegotiatedParameters,
	maxTSDU int,
	profile SizeProfile,
	localRef uint16,
	refs *referenceAllocator,
) *Conn {
	c := &Conn{
		raw:        raw,
		reader:     reader,
		writer:     writer,
		negotiated: neg,
		maxTSDU:    maxTSDU,
		profile:    profile,
		localRef:   localRef,
		refs:       refs,
		readMu:     newOpLock(),
		writeMu:    newOpLock(),
	}
	if raw != nil {
		c.readDeadline = newDirectionDeadline(raw.SetReadDeadline)
		c.writeDeadline = newDirectionDeadline(raw.SetWriteDeadline)
	}
	c.metered, _ = raw.(*meteredConn)
	if c.metered != nil {
		_, c.writeTimeoutTerminal = c.metered.Conn.(*tls.Conn)
	}
	c.state.Store(uint32(stateOpen))
	return c
}

// openReader returns the TPKT reader for the open connection: it refuses a
// packet longer than the negotiated TPDU size plus the TPKT header before it
// allocates the payload. The handshake reader accepts up to 65535 octets.
// go-tpkt reads straight from the stream, so replacing the reader at a packet
// boundary loses no octet. The negotiated size is 128 to 65531 octets, so
// go-tpkt accepts the limit; should it not, the handshake reader is kept.
func openReader(stream net.Conn, maxTPDU int, handshake *tpkt.Reader) *tpkt.Reader {
	r, err := tpkt.NewReader(stream, tpkt.ReaderConfig{MaxPacketLength: maxTPDU + tpkt.HeaderLength})
	if err != nil {
		return handshake
	}
	return r
}

// Negotiated returns a copy of the frozen handshake parameters.
func (c *Conn) Negotiated() NegotiatedParameters {
	if c == nil {
		return NegotiatedParameters{}
	}
	n := c.negotiated
	n.LocalSelector = copyBytes(n.LocalSelector)
	n.RemoteSelector = copyBytes(n.RemoteSelector)
	n.PeerConnectData = copyBytes(n.PeerConnectData)
	return n
}

// LocalAddr returns the local network address, or nil.
func (c *Conn) LocalAddr() net.Addr {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.LocalAddr()
}

// RemoteAddr returns the remote network address, or nil.
func (c *Conn) RemoteAddr() net.Addr {
	if c == nil || c.raw == nil {
		return nil
	}
	return c.raw.RemoteAddr()
}

// Close performs the TP0 T-DISCONNECT operation by closing the underlying stream.
//
// Close is safe to call more than once and from multiple goroutines, and
// concurrently with ReadTSDU and WriteTSDU: a blocked operation returns
// ErrClosed, and so does every later one. The stream is closed and the local
// reference released exactly once, before the first Close returns.
//
// The stream's Close is called once, on the goroutine that ends the
// connection: the first Close, or a ReadTSDU or WriteTSDU that aborts it,
// which then also holds its direction until the stream's Close returns.
// Concurrent Close calls wait for it, so it must not call back into the
// Conn, and one that blocks holds them until it returns; ReadTSDU and
// WriteTSDU calls that start meanwhile see the terminal state first and
// fail at once. If the stream's Close panics, the local reference is still
// released, the panic reaches that goroutine's caller, and every later call
// returns the terminal error.
//
// Close does not return nil. It returns ErrClosed when it ended the
// connection, and on every later call; when the connection had already ended
// for another reason (the peer went away, a protocol error, a context that
// ended an operation after octets had moved), it returns that first cause.
// Nil-receiver Close is not promised.
func (c *Conn) Close() error {
	if c == nil {
		return fmt.Errorf("%w", ErrNilReceiver)
	}
	return c.finish(terminalClosed, ErrClosed)
}

func (c *Conn) finish(kind terminalKind, err error) error {
	c.termOnce.Do(func() {
		c.termMu.Lock()
		c.termKind = kind
		c.termErr = err
		c.termMu.Unlock()
		if kind == terminalClosed {
			c.state.Store(uint32(stateClosing))
		} else {
			c.state.Store(uint32(stateAborted))
		}
		// The stream's Close is the caller's code: when it panics, the
		// reference is still released and the panic reaches the caller.
		defer c.releaseRef()
		if c.raw != nil {
			_ = c.raw.Close()
		}
		if kind == terminalClosed {
			c.state.Store(uint32(stateClosed))
		}
	})
	return c.terminalError()
}

func (c *Conn) releaseRef() {
	c.refOnce.Do(func() {
		if c.refs != nil && c.localRef != 0 {
			c.refs.Release(c.localRef)
		}
	})
}

func (c *Conn) terminalError() error {
	c.termMu.Lock()
	defer c.termMu.Unlock()
	if c.termKind == terminalNone {
		return nil
	}
	return c.termErr
}

func (c *Conn) terminalKind() terminalKind {
	c.termMu.Lock()
	defer c.termMu.Unlock()
	return c.termKind
}

// abort records an aborted terminal cause if none is set yet, closes the stream,
// and returns the stored terminal error (first cause wins).
func (c *Conn) abort(err error) error {
	if err == nil {
		err = ErrClosed
	}
	_ = c.finish(terminalAborted, err)
	return c.terminalError()
}

// opLock is a mutex whose Lock gives up when ctx is done.
type opLock chan struct{}

func newOpLock() opLock { return make(opLock, 1) }

func (l opLock) lock(ctx context.Context) error {
	select {
	case l <- struct{}{}:
		return nil
	default:
	}
	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l opLock) unlock() { <-l }

// readProgress and writeProgress return the octets moved so far in each
// direction, and false when that is not tracked.
func (c *Conn) readProgress() (int64, bool) {
	if c.metered == nil {
		return 0, false
	}
	return c.metered.nRead.Load(), true
}

func (c *Conn) writeProgress() (int64, bool) {
	if c.metered == nil {
		return 0, false
	}
	return c.metered.nWritten.Load(), true
}

// armHandshake applies ctx to both directions of conn for the single-goroutine
// connect/accept handshake, the only phase that uses conn.SetDeadline.
func armHandshake(conn net.Conn, ctx context.Context) (disarm func(), err error) {
	if conn == nil {
		return func() {}, fmt.Errorf("%w", ErrInvalidConfig)
	}
	return newDirectionDeadline(conn.SetDeadline).arm(ctx)
}
