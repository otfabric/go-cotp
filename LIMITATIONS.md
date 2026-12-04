# Limitations

Nothing in this library is certified, and no conformance test suite has been run. Requirement-by-requirement status against X.214, X.224, RFC 1006 and RFC 2126 is in [docs/COMPLIANCE.md](docs/COMPLIANCE.md); this page is the summary a user needs before relying on the library.

## Not implemented

- Transport classes other than 0 as a service. Classes 1 to 4 exist at most as wire structures: no state machine, flow control, multiplexing or class 4 checksum.
- TP2 and the rest of RFC 2126 beyond the Class 0 subset.
- An expedited data service. ED and EA are codec only, and the library's ED follows X.224, not the RFC 1006 form.
- Graceful release: a TP0 connection ends by closing the stream. A DR in the open state aborts it, with no DC.
- Extended formats. A DT whose LI is odd is the extended class 2 to 4 format (X.224 §13.7.4 NOTE: an even LI is the normal format, an odd LI the extended one); `Decode` and `DecodeDT` reject it with `ErrUnsupportedDTVariant`. ED, AK and EA are decoded in their normal format only: the codec has no check that tells their extended formats apart.
- Class and alternative-class negotiation, QoS, and the additional-options parameters.
- Native CONS and CLNS transports.

Reconnect, discovery, dialling, TLS configuration and application protocols are out of scope by design ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)).

## Behaviour to know

- A peer SRC-REF of 0 is rejected. Whether this suits real PLCs has not been checked; [testdata/tp0/README.md](testdata/tp0/README.md) records that the installed S7 base often sends 0.
- Segmentation follows X.224 §13.7, not the 65524-octet figure in RFC 1006; the discrepancy is entry E-09 in [docs/COMPLIANCE.md](docs/COMPLIANCE.md#e-rfc-1006-tcp-profile).
- Limits: `MaxTPDULength` from 128 to 65531, reassembled TSDU 4 MiB by default (`MaxTSDULength`), connect data at most 32 octets. The table with every limit, where it is enforced and the test that pins it is in [SECURITY.md](SECURITY.md#resource-limits).
- Memory of a read. `ReadTSDU` keeps the segments received so far in one buffer whose capacity never exceeds `MaxTSDULength`, whatever the size and number of the segments. While that buffer grows, and when the result is handed over, two buffers exist together, so one call holds less than twice `MaxTSDULength`, plus the TPKT packet being read (at most the negotiated `MaxTPDULength` plus the 4-octet TPKT header). A partly received TSDU is held until the call returns: until the final segment arrives, the context ends, the stream fails or the connection is closed. A read loop without a deadline therefore keeps it for as long as the peer leaves the TSDU unfinished; multiply by the connections you admit, and lower `MaxTSDULength` where the application protocol allows.
- No handshake timeout of its own. `Connect` and `Accept` wait for the peer for as long as their context allows; pass a context with a deadline ([SECURITY.md](SECURITY.md#resource-limits)).
- A write timeout over TLS ends the connection. crypto/tls fails every write after one that timed out, so over a `*tls.Conn` a `WriteTSDU` that its context ends after it wrote to the stream aborts the connection (`ErrClosed` with the context error), also when no octet was accepted; over TCP such a write leaves the connection open when the stream accepted no octet ([ERRORS.md](ERRORS.md#connection-sentinels)). go-cotp recognises the `*tls.Conn` type only: pass the `*tls.Conn` itself, because a stream that wraps one in another type is treated like TCP, and its next write after a timeout then fails.
- A stream method that panics. go-cotp does not recover a panic of the caller's `net.Conn` (`Read`, `Write`, `Close` or a deadline setter): it reaches the caller of the go-cotp call that made it, with no lock of the `Conn` left held. A panic in `Read`, `Write` or a deadline setter does not end the `Conn`; whether the stream can still be used is the stream's matter, and the caller decides whether to `Close` it. A panic in the stream's `Close` still releases the local reference.
- The codec's preserving of unknown parameters is for tooling; the service rejects them outside CR.
- Encoders refuse what they cannot write as given: a CDT above 15 or a TPDU-NR above 127 (`ErrMissingRequiredField`), and a DT with parameters but no `DestinationRef` or with a variable part of odd length (`ErrUnsupportedDTVariant`). A tool that holds wider values masks them itself (`cdt & 0x0F`, `nr & 0x7F`) before it encodes.
- DC, ER, AK, EA and RJ have no data field: the decoders refuse octets after their header with `ErrLengthMismatch`. A tool that reads such TPDUs from a capture with octets after them passes `b[:1+int(b[0])]`, the header that LI announces, after checking that `b` holds it.

## Timing

No latency or throughput guarantee. Deadlines come from the caller's context, applied through `net.Conn` deadlines. `make bench` measures locally; no figure is published.

## Not verified

- **Independent COTP peers.** This repository's tests use only this package and test-written raw peers; `testdata/tp0/` fixtures are generated by this package.
- **Indirect use only.** go-s7comm, go-mms and go-iec61850 run their own interop suites through go-cotp against Snap7 and IEC 61850 stacks. These exercise the go-cotp version each of those modules pins in its `go.mod` (v1.3.0 in all three when v1.3.1 was prepared), in the profiles they use, and are not go-cotp evidence for a release.
- **Real devices.** No PLC or IED has been tested from this repository.
- **Platforms.** Tests run on Linux in CI, on amd64 and, nightly, as 32-bit `386` binaries; other platforms are built by `make cross` only.
