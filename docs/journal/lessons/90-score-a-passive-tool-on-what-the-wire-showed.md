---
id: lesson-90-score-a-passive-tool-on-what-the-wire-showed
type: lesson
title: "Score a passive tool with three numbers, found, shown and keyed; a miss counts against the tool only if a recording of the same window shows a handshake selected it"
date: 2026-12-04
audience: [engineer, architect]
rung: opaque
tags: [capture, scoring, cbom, import]
one_line: "An answer key written for an active scan lists everything a server will accept. A passive tool can only record what clients caused to cross the wire while it listened. Scoring it against the key alone mixes two causes of a miss: the tool did not record a fact, or the fact was never there to record. A recording of the same packets, read by rule, separates them."
claims:
  - text: "A recording of eleven handshakes against the mini-agency's nine listeners showed 15 of the 40 keyed wire items selected by a handshake, 12 offered in clear by an SSH server and negotiated by no session, 5 certificates that crossed encrypted in TLS 1.3, and 8 not on the wire at all."
    provenance: "measured 2026-12-04 on xr7620 (x86_64): one client container on the mini-agency's bridge (OpenSSL 3.5.7, OpenSSH 10.0), recorded and read by Zeek 9.0.0 (zeek/zeek:lts at the digest in src/pqch/scout/capture.py) with src/pqch/scout/zeek/shown.zeek, scored by `pqch capture read-pcap --key agency/answer-key.yaml`; no change run in the scratch directory, so no item is set aside as remediated"
  - text: "In TLS 1.3 the server's Certificate message is sent after the handshake keys are in use, so a reader of the packets cannot see it; in TLS 1.2 it is sent in clear. An SSH server's KEXINIT lists every key exchange and host-key algorithm it offers, in clear, before anything is negotiated."
    provenance: "RFC 8446 sections 1.2 and 2 (all handshake messages after ServerHello are encrypted); RFC 5246 sections 7.3 and 7.4.2; RFC 4253 section 7.1"
reuse: [whitepaper, talk, customer-question]
---

# Score a passive tool with three numbers, found, shown and keyed; a miss counts against the tool only if a recording of the same window shows a handshake selected it

## The rule

When a passive tool (a sensor on a mirror port that records the handshakes it
sees) is scored against an answer key, record the packets it saw for the same
window and report three numbers: **found** (keyed items the tool's document
reports), **shown** (keyed items a handshake in the recording actually
selected), and **keyed** (items in the key). A miss is the tool's only when
the item was shown. Every other miss is a property of the traffic or of the
tool's design, and is reported under its own cause.

<figure class="sketch" markdown>
![A bar of the mini-agency's 40 keyed wire items split into four parts by what a recording of eleven handshakes showed: 15 selected by a handshake, ringed in red; 12 that an SSH server offered in clear and no session chose; 5 certificates that crossed encrypted in TLS 1.3; 8 never on the wire. Below: a passive miss counts against the tool only inside the ring; an active scan is asked for all 40.](../img/sketches/90-found-shown-keyed.svg)
<figcaption>What one recording showed of the key. Only the ringed part can be held against a passive tool.</figcaption>
</figure>

## Why

An answer key for a wire inventory is written from what each server will
accept: every key-exchange group, every host key, every certificate. An active
scanner asks for each in turn, so the whole key is within its reach. A passive
tool asks for nothing. It sees one choice per handshake: the group the server
selected for that client, the SSH key exchange that session negotiated. A
server that accepts four curves and is visited by clients that all prefer the
same one shows a passive listener one curve, however good the listener is.

So a passive tool's score against the full key is the product of two things:
how much of the key the window's clients exercised, and how much of that the
tool recorded. The first is a fact about the client mix, and whoever chose the
clients chose the ceiling. If the mix was built from the answer key (one
pinned curve per listener, one pinned SSH key exchange), the ceiling was
raised by hand; if it was a few default clients, most of the key was never on
the wire. Neither says anything about the tool.

Four states cover every keyed wire item in a recording:

| State | What crossed the wire | A passive tool |
|---|---|---|
| selected | a handshake used it: the TLS 1.3 key share or TLS 1.2 ServerKeyExchange curve the server chose, RSA key transport completed, a certificate served in TLS 1.2, a negotiated SSH key exchange or host key | can record it; a miss here is the tool's |
| offered | an SSH server listed it in its KEXINIT, which is sent in clear, and no session negotiated it | can record it only if it reads offers as well as choices |
| encrypted | the certificate of a listener whose every handshake was TLS 1.3 | cannot read it from the packets; a tool that reports it got it another way, usually by connecting itself |
| none | nothing | cannot know it |

"Offered" exists only where a protocol sends its lists in clear. SSH does. A
TLS server never lists its groups in clear: it answers one client's list with
one choice, and where TLS 1.3 lets it send its own list (`supported_groups`,
RFC 8446 section 4.2.7), that goes inside EncryptedExtensions.

## When it applies

Whenever a tool that only listens is compared with a key, with an active
scanner, or with another passive tool. It applies to the workbench's own
capture layer as much as to an imported document. It does not apply to an
active scanner, which is asked for the whole key, or to host and code layers,
which no wire recording shows.

The recording must be of the same packets over the same period as the tool's
document: the same mirror, the same start and end. A fact the tool reports and
the recording does not show selected is not an error by itself: it may have
come from before the window, or from a connection the tool made.

## How to apply it

Record the mirror for the window with full packets (a truncated handshake
cannot be read), write a `window.json` beside the pcap (label, from, to,
interface, filter, and the population each client address belongs to), and
read it with the pinned Zeek, offline:

```sh
PQCH_PCAP_DIR=/path/to/recording docker compose --project-directory . -f capture/compose.yaml run --rm pcap
pqch capture read-pcap --scope scope.json --dir /path/to/recording --key agency/answer-key.yaml
```

This makes a run of kind `capture-pcap`: findings confined to the scope's
listeners and to the window, each marked `shown: selected` or `shown: offered`
(the field records the state; the number *shown* counts only `selected`),
with the client addresses that selected it and when it was first selected.
Scored, it is also the workbench's own passive row on those packets. Then
score the other tool's document against the same run:

```sh
pqch import their-export.cdx.json --scope scope.json --key agency/answer-key.yaml \
  --observed selected --window FROM/TO --shown <capture-pcap run>
```

The report prints found / shown / keyed and every miss under one cause: shown
and not recorded, offered in clear and not selected, crossed encrypted, never
on the wire, or out of reach in the key itself. Without `--shown` the misses
are still split by what the document alone can say: the listener is absent
from it, or the listener is there and the fact is not.

Keep the clients honest. Choose them from who uses each service, at default
settings, and put any client whose choices were taken from the answer key on
its own address and its own labelled window. `by_client` then separates what
ordinary traffic showed from what the probes showed, and the time each item
was first selected says how long a listener has to wait for it.

## Scope

The four states are read from TLS and SSH handshakes as Zeek 9.0.0 parses
them. A handshake cut by the start of the recording, or a long-lived session
opened before it, shows nothing. Symmetric ciphers, MACs and protocol versions
are recorded and are not keyed, so they are not in the three numbers.
