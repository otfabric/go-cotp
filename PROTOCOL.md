# COTP protocol introduction

For readers who do not know COTP yet. It explains the words and the shape of
the protocol that the other documents of `go-cotp` assume. It does not
replace ITU-T X.224.

## What it is

COTP, the Connection-Oriented Transport Protocol, is the transport layer of
the ISO/OSI model: ITU-T X.224, also published as ISO/IEC 8073. It opens a
connection between two named applications, cuts long messages into packets and
puts them together again.

On today's networks TCP already does the hard part, so COTP runs on top of it
(RFC 1006) in its simplest form, class 0, or TP0. It survives because
Siemens S7 communication and MMS, and with it IEC 61850, were designed on it.

`go-cotp` offers TP0 as a service, for both sides, and encodes the packets of
all classes; [LIMITATIONS.md](LIMITATIONS.md) lists what it does not do.

## Roles and data model

One side calls, the other accepts. After that both send messages whenever
they like.

A TCP port names a host's whole COTP service, not one application. The
application is named by a **TSAP**, a short octet string on each side that
the caller sends when it connects. In S7 communication, for example, the
called TSAP holds the rack and slot of the CPU.

What travels is a **TSDU**, one complete message of the application, of any
length. It is sent as one or more **TPDUs**, the packets.

## On the wire

```text
TCP port 102
  └─ TPKT     packet boundaries (RFC 1006)
       └─ COTP     this protocol
            └─ S7comm, or ISO session and MMS
```

| TPDU | Code | Purpose |
|---|---|---|
| CR | `E0` | connection request: class, TSAPs, proposed packet size |
| CC | `D0` | connection confirm: what the called side accepts |
| DT | `F0` | data, with a bit that marks the last packet of a TSDU |
| DR | `80` | disconnect request: also the refusal of a CR |
| ER | `70` | error: the peer sent something invalid |

| Layer | Role | Package |
|---|---|---|
| TPKT | framing | [go-tpkt](https://github.com/otfabric/go-tpkt) |
| COTP | packets and the TP0 service | `cotp` (module root) |

## A typical exchange

```mermaid
sequenceDiagram
    participant C as Calling side
    participant S as Called side
    C->>S: TCP connect to port 102
    C->>S: CR (class 0, both TSAPs, packet size)
    S-->>C: CC (packet size accepted)
    C->>S: DT (more to come)
    C->>S: DT (last packet of the TSDU)
    S-->>C: DT (last packet of the answer)
    C->>S: TCP close
```

- A called side that does not know the TSAP, or has no free connection,
  answers the CR with a DR or closes the connection.
- The two DTs of the request are one TSDU: the application sees one message.
- TP0 has no goodbye. A connection ends when the TCP connection does.

## Terms

| Term | Meaning |
|---|---|
| TP0, class 0 | the simplest transport class: no numbering, retransmission or multiplexing |
| TPDU | one COTP packet |
| TSDU | one message of the application, sent in one or more TPDUs |
| EOT | the bit in a DT that marks the last one of a TSDU |
| TSAP | the name of the application on one side; also called a selector |
| LI | length indicator: the first octet of a TPDU, the length of its header |
| Reference | a number each side gives the connection, sent in CR and CC |

## Security

COTP has none. A TSAP is an address and not a password: anyone who can reach
the port can send it. Protect the connection with the network, or with TLS
below TPKT where both sides support it. [SECURITY.md](SECURITY.md) describes
the limits this library applies to a hostile peer.

## What to read next

- [README.md](README.md): install, a client and a server
- [docs/TP0_API_DESIGN.md](docs/TP0_API_DESIGN.md): the service in detail
- [LIMITATIONS.md](LIMITATIONS.md): what is not implemented
- [go-tpkt's introduction](https://github.com/otfabric/go-tpkt/blob/main/PROTOCOL.md): the layer below
- [ITU-T X.224](https://www.itu.int/rec/T-REC-X.224), free to download
