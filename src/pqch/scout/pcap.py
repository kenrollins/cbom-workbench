"""A recording of the wire, read offline: what a passive tool on the same packets could have seen.

Somebody records a window of traffic (a pcap of a mirror port), Zeek reads it with
`zeek/shown.zeek`, and this module turns Zeek's logs into one run of kind `capture-pcap` under the
scope whose listeners the recording is of. Nothing is sent. It is the workbench's own passive view
of exactly the packets another passive tool saw, so the two can be scored on one estate, and it is
the list of what was *shown*: a passive tool cannot record a fact no client caused to cross the wire.

Every finding says how the fact crossed (`parameters.shown`):
- `selected`: a handshake used it: the group or curve a server chose (TLS 1.3 key share, TLS 1.2
  ServerKeyExchange), RSA key transport completed, a certificate served in clear (TLS 1.2 and
  earlier), an SSH key exchange or host key negotiated;
- `offered`: an SSH server listed it in its KEXINIT, which crosses in clear, and no session in the
  recording negotiated it.
and from which client addresses (`by_client`), so populations of clients can be told apart, and when
a handshake first selected it and from where (`first_selected`, `first_selected_by`): how long a
passive tool has to listen before it could know the fact.

A directory of one recording holds the pcaps, `window.json` (who recorded what, when, with which
filter) and `zeek/<pcap name>/` with Zeek's logs for each pcap (capture/compose.yaml, service `pcap`).
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from pqch.common import sha256_hex, ulid
from pqch.run import Run
from pqch.scout import names
from pqch.scout.capture import HYBRID, SCHEMA, ZEEK_IMAGE_DIGEST, _key_transport, _rows, _ts, version_name

TOOL = {"tool": "zeek", "version": "lts", "image_digest": ZEEK_IMAGE_DIGEST, "profile": "capture-pcap"}
LOGS = ("posture", "ssh", "sshoffer", "servercert")
_CURVES = {"prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
_FAMILY = {"rsa": "RSA", "ecdsa": "ECDSA", "dsa": "DSA"}


def _file_sha256(p: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def recordings(directory: Path) -> list[Path]:
    """The pcap files of one recording, in name order (names sort by time when a recording rotates)."""
    return sorted(p for p in directory.iterdir() if p.is_file() and (".pcap" in p.name))


def load_window(directory: Path) -> dict:
    """`window.json`, checked against the files beside it: a hash it states must be the file's."""
    wp = directory / "window.json"
    if not wp.is_file():
        raise ValueError(f"{directory} holds no window.json (who recorded what, when, on which interface)")
    window = json.loads(wp.read_text())
    for need in ("label", "from", "to", "interface"):
        if not window.get(need):
            raise ValueError(f"window.json gives no `{need}`")
    pcaps = recordings(directory)
    if not pcaps:
        raise ValueError(f"{directory} holds no pcap")
    files = []
    for p in pcaps:
        digest = _file_sha256(p)
        stated = (window.get("sha256") or {}).get(p.name)
        if stated and stated.lower() != digest:
            raise ValueError(f"{p.name}: window.json states sha256 {stated[:12]}…, the file's is {digest[:12]}…")
        if not (directory / "zeek" / p.name).is_dir():
            raise ValueError(f"{p.name} has not been read: no zeek/{p.name}/ beside it "
                             "(run the `pcap` service of capture/compose.yaml on this directory)")
        files.append({"name": p.name, "sha256": digest, "bytes": p.stat().st_size})
    return {**window, "files": files}


def _epoch(iso: str) -> float:
    from datetime import datetime

    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


def _cert_family(row: dict) -> str:
    """The family the key names: Zeek's key type for the classical ones, else the key algorithm as written."""
    return _FAMILY.get(str(row.get("key_type") or "").lower()) or names.algorithm_name(str(row.get("key_alg") or "unknown"))


def _cert_params(row: dict) -> dict:
    out = {"subject": row.get("subject"), "issuer": row.get("issuer"),
           "serial": str(row.get("serial") or "").lower() or None, "signature": row.get("sig_alg"),
           "cert_sha256": row.get("sha256"), "self_signed": row.get("subject") == row.get("issuer")}
    if str(row.get("key_type") or "").lower() == "rsa":
        out["key_bits"] = row.get("key_length")
    if row.get("curve"):
        out["curve"] = _CURVES.get(row["curve"], row["curve"])
    return {k: v for k, v in out.items() if v is not None}


def ingest(var: str | Path, scope: dict, directory: str | Path, *, hardware: str = "unlabelled",
           signer=None, operator: str = "operator") -> tuple[Run, dict]:
    """Read one recording's Zeek logs into a new `capture-pcap` run. Findings are confined to the
    scope's listeners; a listener the recording shows and the scope does not name is counted in the
    summary (`outside_scope`) and nothing more is said of it."""
    var, directory = Path(var), Path(directory)
    window = load_window(directory)
    run = Run.start_recording(var, scope, window)
    listeners = {(e["host"], e["port"]): e for e in scope.get("endpoints", [])}
    outside: Counter = Counter()

    scan_ids: dict[str, str] = {}
    rows: dict[str, list[tuple[str, dict]]] = {k: [] for k in LOGS}
    all_ts: list[float] = []
    for f in window["files"]:
        d = directory / "zeek" / f["name"]
        n, ts = 0, []
        for kind in LOGS:
            p = d / f"{kind}.log"
            if p.is_file():
                for r in _rows(p):
                    rows[kind].append((f["name"], r))
                    ts.append(r["ts"])
                    n += 1
        loss = [r for p in [d / "capture_loss.log"] if p.is_file() for r in _rows(p)]
        ev = run.ledger.append("scan.completed", {"kind": "runner", "id": "pqch-pcap"}, {
            "profile": "capture-pcap", "target": {"interface": window["interface"], "file": f["name"]},
            "tool": TOOL["tool"], "version": TOOL["version"], "image_digest": ZEEK_IMAGE_DIGEST,
            "started_at": _ts(min(ts)) if ts else window["from"], "ended_at": _ts(max(ts)) if ts else window["to"],
            "duration_ms": int((max(ts) - min(ts)) * 1000) if ts else 0,
            "hardware": hardware, "status": "ok", "exit_code": 0,
            "raw": str(directory / f["name"]), "raw_sha256": f["sha256"], "records": n,
            "capture_loss_bp": round(max((r.get("percent_lost") or 0) for r in loss) * 100) if loss else None})
        scan_ids[f["name"]] = ev["id"]
        all_ts += ts

    hosts = {h for h, _p in listeners}
    t0, t1 = _epoch(window["from"]), _epoch(window["to"])
    left = Counter()

    only = set(window.get("clients") or [])

    def inside(host: str, port: int, ts: float, client: str | None = None) -> bool:
        """A record this run reads: inside the window, at a listener the scope names, and from one of
        the window's `clients` when it names any (so a recording can be read once for the ordinary
        clients and once with the probes, or without a sensor's own queries)."""
        if not t0 <= ts <= t1:
            left["outside_window"] += 1
            return False
        if only and client not in only:
            left["other_clients"] += 1
            return False
        if (host, port) in listeners:
            return True
        if host in hosts:
            outside[f"{host}:{port}"] += 1
        else:
            left["other_hosts"] += 1
        return False

    # (subject key, type, role, name) -> the merged fact
    facts: dict[tuple, dict] = {}

    def fact(host: str, port: int, protocol: str, type_: str, role: str, name: str, shown: str, client: str | None,
             file: str, ts: float, **params) -> dict:
        ep = listeners[(host, port)]
        f = facts.setdefault((host, port, type_, role, name), {
            "subject": {"kind": "endpoint", "host": host, "port": port, "protocol": ep.get("protocol", protocol),
                        **({"sni": ep["sni"]} if ep.get("sni") else {})},
            "type": type_, "role": role, "name": name, "selected": 0, "offered": 0,
            "by_client": Counter(), "files": set(), "last": ts, "first": None, "params": {}})
        f[shown] += 1
        if client and shown == "selected":
            f["by_client"][client] += 1
            if f["first"] is None or ts < f["first"][0]:
                f["first"] = (ts, client)
        f["files"].add(file)
        f["last"] = max(f["last"], ts)
        for k, v in params.items():
            if isinstance(v, list):
                f["params"][k] = sorted(set(f["params"].get(k, [])) | set(v))
            elif v is not None:
                f["params"].setdefault(k, v)
        return f

    handshakes: dict[tuple, Counter] = defaultdict(Counter)       # listener -> negotiated version -> n
    for file, r in rows["posture"]:
        host, port = r["server"], r["server_port"]
        if not inside(host, port, r["ts"], r["client"]):
            continue
        chosen = r.get("server_key_share") or r.get("server_ecdh_curve")
        ver = version_name(r["version"]) if r.get("version") else None
        if ver:
            handshakes[(host, port)][ver] += 1
            fact(host, port, "tls", "protocol", "other", ver, "selected", r["client"], file, r["ts"])
        if chosen is not None:
            fact(host, port, "tls", "algorithm", "key-establishment", names.tls_group(chosen), "selected", r["client"],
                 file, r["ts"], iana_id=chosen, hybrid=chosen in HYBRID, tls_versions=[ver] if ver else [])
        elif _key_transport(r):
            fact(host, port, "tls", "algorithm", "key-establishment", "RSA", "selected", r["client"], file, r["ts"],
                 key_transport=True, suites=[r["cipher"]])
    leaf_seen: set[tuple] = set()
    chains: dict[str, list[dict]] = defaultdict(list)
    for _file, r in rows["servercert"]:
        chains[r["uid"]].append(r)
    for file, r in rows["servercert"]:
        host, port = r["server"], r["server_port"]
        if r.get("position") != 0 or (host, port) not in listeners or not t0 <= r["ts"] <= t1 \
                or (only and r["client"] not in only):
            continue
        rest = [{"position": c["position"], "family": _cert_family(c), **_cert_params(c)}
                for c in sorted(chains[r["uid"]], key=lambda c: c["position"]) if c["position"]]
        f = fact(host, port, "tls", "certificate", "signature", _cert_family(r), "selected", r["client"], file, r["ts"],
                 **_cert_params(r))
        if rest and (host, port, r.get("sha256")) not in leaf_seen:
            f["params"]["served_chain"] = rest
        leaf_seen.add((host, port, r.get("sha256")))

    for file, r in rows["ssh"]:
        host, port = r["id.resp_h"], r["id.resp_p"]
        if not inside(host, port, r["ts"], r["id.orig_h"]):
            continue
        handshakes[(host, port)]["SSH 2.0"] += 1
        if r.get("kex_alg"):
            fact(host, port, "ssh", "algorithm", "key-establishment", names.SSH_KEX.get(r["kex_alg"], r["kex_alg"]),
                 "selected", r["id.orig_h"], file, r["ts"], ssh_names=[r["kex_alg"]],
                 server_software=[r["server"]] if r.get("server") else [])
        if r.get("host_key_alg"):
            fact(host, port, "ssh", "algorithm", "signature", names.SSH_HOSTKEY.get(r["host_key_alg"], r["host_key_alg"]),
                 "selected", r["id.orig_h"], file, r["ts"], ssh_names=[r["host_key_alg"]])
    for file, r in rows["sshoffer"]:
        host, port = r["server"], r["server_port"]
        if not r.get("is_server") or (host, port) not in listeners or not t0 <= r["ts"] <= t1 \
                or (only and r["client"] not in only):
            continue
        for alg in r.get("kex", []):
            if not names.SSH_KEX_IGNORE.match(alg):
                fact(host, port, "ssh", "algorithm", "key-establishment", names.SSH_KEX.get(alg, alg), "offered", None,
                     file, r["ts"], ssh_names=[alg])
        for alg in r.get("host_key", []):
            fact(host, port, "ssh", "algorithm", "signature", names.SSH_HOSTKEY.get(alg, alg), "offered", None,
                 file, r["ts"], ssh_names=[alg])

    from pqch import schemas
    from pqch.scout.normalize import fingerprint

    actor = {"kind": "scanner", "id": "zeek"}
    counts = Counter()
    for key in sorted(facts, key=lambda k: tuple(str(x) for x in k)):
        f = facts[key]
        shown = "selected" if f["selected"] else "offered"
        counts[shown] += 1
        first = sorted(f["files"])[0]
        how = (f"selected on {f['selected']} handshakes" if f["selected"] else
               f"offered by the server in {f['offered']} KEXINITs, negotiated by no session in the recording")
        asset = {"type": f["type"], "role": f["role"], "name": f["name"],
                 "parameters": {**f["params"], "shown": shown, "selected": f["selected"],
                                **({"offered": f["offered"]} if f["offered"] else {}),
                                **({"first_selected": _ts(f["first"][0]), "first_selected_by": f["first"][1]}
                                   if f["first"] else {}),
                                "by_client": dict(sorted(f["by_client"].items()))}}
        finding = {"schema": SCHEMA, "id": ulid(), "observed_at": _ts(f["last"]), "layer": "wire",
                   "source": dict(TOOL), "subject": f["subject"], "asset": asset,
                   "evidence": {"raw": str(directory / first), "sha256": next(x["sha256"] for x in window["files"]
                                                                              if x["name"] == first),
                                "excerpt": f"{f['name']} at {f['subject']['host']}:{f['subject']['port']}: {how}"[:400]}}
        finding["fingerprint"] = fingerprint("wire", f["subject"], asset)
        schemas.validate(finding)
        run.ledger.append("finding.observed", actor, finding, inputs=sorted(scan_ids[x] for x in f["files"]))

    span = [_ts(min(all_ts)), _ts(max(all_ts))] if all_ts else [window["from"], window["to"]]
    summary = {"run": run.id, "label": window["label"], "files": len(window["files"]),
               "findings": sum(counts.values()), "selected": counts["selected"], "offered": counts["offered"],
               "span": span, "window": [window["from"], window["to"]],
               "listeners": {f"{h}:{p}": dict(v) for (h, p), v in sorted(handshakes.items())},
               "silent_listeners": sorted(f"{h}:{p}" for (h, p) in listeners if (h, p) not in handshakes),
               "outside_scope": dict(sorted(outside.items())),
               "outside_window": left["outside_window"], "other_hosts": left["other_hosts"],
               "other_clients": left["other_clients"], "clients": sorted(only) or None,
               "dropped_by_kernel": window.get("dropped_by_kernel")}
    run.ledger.append("scan.completed", {"kind": "runner", "id": "pqch-pcap"}, {
        "profile": "capture-pcap-summary", "target": {"interface": window["interface"]},
        "tool": TOOL["tool"], "version": TOOL["version"], "image_digest": ZEEK_IMAGE_DIGEST,
        "started_at": span[0], "ended_at": span[1], "duration_ms": 0, "hardware": hardware, "status": "ok",
        "exit_code": 0, "raw": str(directory),
        "raw_sha256": sha256_hex(json.dumps(sorted(scan_ids), separators=(",", ":")).encode()),
        **{k: v for k, v in summary.items() if k != "run"}})
    run.close(signer)
    summary["signed"] = signer is not None
    return run, summary
