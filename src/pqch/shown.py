"""Shown: which keyed wire items a recording of the wire actually exercised.

A passive tool is scored against an answer key written for an active scan, and its misses have two
causes the score alone mixes: the tool did not record a fact, or no client ever caused that fact to
cross the wire. A `capture-pcap` run (scout/pcap.py) of the same window settles which, item by item:

  selected   a handshake in the recording used it
  offered    an SSH server listed it in clear and no session negotiated it
  encrypted  it crossed, but where a passive reader cannot see it: the certificate of a listener
             whose every handshake in the recording was TLS 1.3
  none       never on the wire in the recording

Rules only; the recording's own findings say `shown` and `by_client`.
"""

from __future__ import annotations

from pqch.score import AddressMap, _component_view, _original, matches

STATES = ("selected", "offered", "encrypted", "none")
# The cause of a miss, in the words a report prints. Order is the order they are listed in.
CAUSES = {
    "shown-not-recorded": "shown on the wire, not recorded",
    "offered-not-selected": "offered in clear, not selected by any client",
    "encrypted": "crossed encrypted (a TLS 1.3 certificate): not readable passively",
    "never-on-the-wire": "never on the wire in the window",
    "out-of-reach": "out of reach in the key itself",
    "listener-absent": "the listener is absent from the document",
    "fact-absent": "the listener is in the document, the fact is not",
}


def wire_items(key: dict) -> list[dict]:
    return [i for i in key["items"] if i["layer"] == "wire" and i["class"] in ("present", "out-of-reach")]


def shown_items(bom: dict, key: dict, amap: AddressMap | None = None) -> dict[str, dict]:
    """Each keyed wire item's state in a recording's CBOM, and the client addresses that selected it."""
    comps = [v for c in bom.get("components", []) if (v := _component_view(c))]
    for c in comps:
        c["subject"] = _original(c["subject"], amap)
    versions: dict[tuple, set[str]] = {}
    for c in comps:
        if c["layer"] == "wire" and c["type"] == "protocol" and c["subject"].get("kind") == "endpoint":
            versions.setdefault((c["subject"]["host"], c["subject"]["port"]), set()).add(c["name"])
    out = {}
    for item in wire_items(key):
        hits = [c for c in comps if matches(item, c)]
        by_client: dict[str, int] = {}
        for c in hits:
            for addr, n in (c["parameters"].get("by_client") or {}).items():
                by_client[addr] = by_client.get(addr, 0) + n
        listener = (item["subject"]["host"], item["subject"].get("port"))
        seen = versions.get(listener, set())
        if any(c["parameters"].get("shown") == "selected" for c in hits):
            state = "selected"
        elif hits:
            state = "offered"
        elif item.get("asset", {}).get("type") == "certificate" and seen and all(v == "TLS 1.3" for v in seen):
            state = "encrypted"
        else:
            state = "none"
        firsts = sorted((c["parameters"]["first_selected"], c["parameters"].get("first_selected_by"))
                        for c in hits if c["parameters"].get("first_selected"))
        out[item["id"]] = {"state": state, "by_client": dict(sorted(by_client.items())),
                           "listener_seen": bool(seen) or bool(hits),
                           **({"first_selected": firsts[0][0], "first_selected_by": firsts[0][1]} if firsts else {})}
    return out


def tally(shown: dict[str, dict], remediated: set[str] = frozenset()) -> dict:
    """Counts by state over the items still in the count, and the items each client address selected."""
    live = {k: v for k, v in shown.items() if k not in remediated}
    by_source: dict[str, list[str]] = {}
    for item, v in live.items():
        for addr in v["by_client"]:
            by_source.setdefault(addr, []).append(item)
    return {"keyed": len(live), **{s: sorted(k for k, v in live.items() if v["state"] == s) for s in STATES},
            "by_source": {a: sorted(v) for a, v in sorted(by_source.items())}}


def _document_listeners(findings: list[dict], amap: AddressMap | None) -> dict[tuple, dict]:
    """What a document says of each listener, at the original's address: its protocol and versions."""
    out: dict[tuple, dict] = {}
    for f in findings:
        s = _original(f["subject"], amap)
        if f["layer"] != "wire" or s.get("kind", "endpoint") != "endpoint" or "port" not in s:
            continue
        ln = out.setdefault((s["host"], s["port"]), {"protocol": s.get("protocol"), "versions": set()})
        if f["asset"]["type"] == "protocol":
            ln["versions"].add(f["asset"]["name"])
    return out


def causes(row: dict, key: dict, findings: list[dict], amap: AddressMap | None = None,
           shown: dict[str, dict] | None = None) -> list[dict]:
    """Why each keyed wire item a document did not report is missing, as the tool can tell it.

    Without a recording: out of reach in the key, the listener absent from the document, or the
    listener present and the fact absent (grouped by what kind of fact, and by the protocol versions
    the document gives the listener, since a group missing from a TLS 1.2-only listener is a
    different thing from one missing beside TLS 1.3). With a recording's `shown`, the last two are
    replaced by what the wire showed. A remediated item is not a miss and is not listed."""
    items = {i["id"]: i for i in wire_items(key)}
    remediated = {r["item"] for r in row.get("remediated", [])}
    listeners = _document_listeners(findings, amap)
    groups: dict[tuple, list[str]] = {}
    for item_id in row.get("missed", []):
        item = items.get(item_id)
        if item is None or item_id in remediated:
            continue
        state = (shown or {}).get(item_id, {}).get("state")
        ln = listeners.get((item["subject"]["host"], item["subject"].get("port")))
        asset = item.get("asset", {})
        what = "certificate" if asset.get("type") == "certificate" else asset.get("role", asset.get("type", "fact"))
        detail = None
        if state == "selected":
            cause = "shown-not-recorded"
        elif state == "offered":
            cause = "offered-not-selected"
        elif state == "encrypted":
            cause = "encrypted"
        elif item["class"] == "out-of-reach":
            cause = "out-of-reach"
        elif state == "none":
            cause = "never-on-the-wire"
        elif ln is None:
            cause = "listener-absent"
        else:
            cause = "fact-absent"
        if cause in ("fact-absent", "shown-not-recorded") and ln is not None:
            detail = f"{ln['protocol'] or 'listener'} {what}" + (
                f", document gives the listener {' and '.join(sorted(ln['versions']))}" if ln["versions"] else "")
        elif cause == "shown-not-recorded":
            detail = "the listener is absent from the document"
        groups.setdefault((cause, detail), []).append(item_id)
    order = list(CAUSES)
    return [{"cause": c, "text": CAUSES[c], **({"detail": d} if d else {}), "items": ids}
            for (c, d), ids in sorted(groups.items(), key=lambda kv: (order.index(kv[0][0]), kv[0][1] or ""))]
