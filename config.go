// SPDX-License-Identifier: MIT

package cotp

import "context"

// Class is an X.224 transport protocol class.
type Class uint8

const Class0 Class = 0

// ClientConfig configures the initiating TP0/ITOT handshake (Connect).
type ClientConfig struct {
	LocalSelector  []byte
	RemoteSelector []byte
	MaxTPDULength  int
	MaxTSDULength  int
	ConnectData    []byte
	SizeProfile    SizeProfile
}

// ServerConfig configures the responding TP0/ITOT handshake (Accept).
type ServerConfig struct {
	// LocalSelector default accept policy:
	//   nil            → no called-selector requirement
	//   non-nil empty  → CR must present CalledSelector of length 0
	//   non-empty      → CR must present CalledSelector equal exactly
	LocalSelector []byte
	MaxTPDULength int
	MaxTSDULength int
	// OnConnect decides accept/reject. Nil = defaultAutoAccept.
	// Indication fields are defensive copies (safe to retain).
	//
	// OnConnect runs on the goroutine that called Accept, after the CR was
	// read and before the CC is written, with the context given to Accept
	// and while that context's deadline is armed on the stream. go-cotp
	// holds no lock and no local reference while it runs, and starts no
	// goroutine of its own: concurrent Accept calls run their OnConnect
	// concurrently, so it must be safe for concurrent use. No Conn exists
	// yet, so it has nothing to call back into; it may call any other
	// function of go-cotp, Accept and Close of other connections included.
	// A callback that blocks stalls that handshake only; no other connection
	// waits for it. go-cotp keeps no budget of handshakes: how many run at
	// once is the caller's accept loop's choice.
	//
	// Accept waits for OnConnect to return and does not interrupt it when
	// the context ends, so nothing of it is abandoned. A decision returned
	// after the context ended is not applied: Accept writes no CC, closes
	// the stream and returns ErrClosed with the context's error. A panic in
	// OnConnect is not recovered: it reaches the caller of Accept, after
	// Accept has closed the stream. A call of runtime.Goexit closes the
	// stream as well, and Accept does not return.
	OnConnect   func(context.Context, ConnectIndication) (AcceptDecision, error)
	SizeProfile SizeProfile
	// EchoSelectors returns the CR's transport selectors in the CC
	// (X.224 §13.3.4: "If a Transport-Selector is given in the request it
	// may be returned in the confirmation"): the calling selector as 0xC1
	// and, as the responding selector 0xC2, LocalSelector when non-nil,
	// otherwise the CR's called selector. A selector absent from the CR
	// stays absent. False (the default) sends only LocalSelector, as before.
	EchoSelectors bool
}

// ConnectIndication is presented to server connection policy.
// All slices are defensive copies.
type ConnectIndication struct {
	CallingSelector []byte
	CalledSelector  []byte
	ProposedClass   Class
	// MaxTPDULength is the ceiling presented to policy (preferred offer when present).
	MaxTPDULength int
	ConnectData   []byte
	SourceRef     uint16
}

// AcceptDecision is the policy result for a connection indication.
type AcceptDecision struct {
	Action ConnectAction
	// MaxTPDULength is an additional policy ceiling when non-zero.
	MaxTPDULength int
	ConnectData   []byte
	RejectReason  DisconnectReason // meaningful only when Action == ConnectReject
}

// NegotiatedParameters are frozen after a successful CR/CC handshake.
// All slices are defensive copies. Selector nil means absent; non-nil empty means present len 0.
// On the client RemoteSelector is the CC's responding selector when the CC
// carries one (it may differ from ClientConfig.RemoteSelector), otherwise
// the requested one; on the server LocalSelector is the responding selector
// sent in the CC and RemoteSelector the CR's calling selector.
type NegotiatedParameters struct {
	Class           Class
	MaxTPDULength   int
	LocalRef        uint16
	RemoteRef       uint16
	LocalSelector   []byte
	RemoteSelector  []byte
	PeerConnectData []byte
}

func (cfg ClientConfig) preflight() (maxTPDU, maxTSDU int, err error) {
	if err := validateSizeProfile(cfg.SizeProfile); err != nil {
		return 0, 0, err
	}
	maxTPDU, err = normalizeConfiguredMax(cfg.MaxTPDULength)
	if err != nil {
		return 0, 0, err
	}
	if err := validateMaxTSDULength(cfg.MaxTSDULength); err != nil {
		return 0, 0, err
	}
	maxTSDU = cfg.MaxTSDULength
	if maxTSDU == 0 {
		maxTSDU = DefaultMaxTSDULength
	}
	if err := validateSelectorLength(cfg.LocalSelector, "LocalSelector"); err != nil {
		return 0, 0, err
	}
	if err := validateSelectorLength(cfg.RemoteSelector, "RemoteSelector"); err != nil {
		return 0, 0, err
	}
	if err := validateConnectDataLength(cfg.ConnectData); err != nil {
		return 0, 0, err
	}
	return maxTPDU, maxTSDU, nil
}

func (cfg ServerConfig) preflight() (maxTPDU, maxTSDU int, err error) {
	if err := validateSizeProfile(cfg.SizeProfile); err != nil {
		return 0, 0, err
	}
	maxTPDU, err = normalizeConfiguredMax(cfg.MaxTPDULength)
	if err != nil {
		return 0, 0, err
	}
	if err := validateMaxTSDULength(cfg.MaxTSDULength); err != nil {
		return 0, 0, err
	}
	maxTSDU = cfg.MaxTSDULength
	if maxTSDU == 0 {
		maxTSDU = DefaultMaxTSDULength
	}
	if err := validateSelectorLength(cfg.LocalSelector, "LocalSelector"); err != nil {
		return 0, 0, err
	}
	return maxTPDU, maxTSDU, nil
}

func copyBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// closeOnFailure returns a function that closes conn once, unless *success
// is true when it runs. Connect and Accept call it before the handshake's
// deadline is cleared and again on return, for the exits before the deadline
// is armed.
func closeOnFailure(conn interface{ Close() error }, success *bool) func() {
	closed := false
	return func() {
		if *success || closed {
			return
		}
		closed = true
		closeConn(conn)
	}
}

func closeConn(conn interface{ Close() error }) {
	if conn != nil {
		_ = conn.Close()
	}
}
