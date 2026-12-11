"""A recording of the wire, read offline: what was shown, and why a passive tool's miss is a miss."""

import json

import pytest

from pqch import shown
from pqch.cbom import project
from pqch.ledger import verify
from pqch.scout import pcap

SCOPE = {
    "schema": "pqch.scope/1", "id": "01M40W6W873YWJMWPKGMK3YBMN", "estate": "external", "owned": False,
    "authorized_by": "the owner, for the test", "images": [], "sources": [], "reach": {"kind": "local"},
    "copy": {"of": "mini-agency", "taken": "2026-11-01T12:00:00Z", "carries": [], "note": "test copy"},
    "endpoints": [
        {"host": "10.20.30.101", "port": 443, "transport": "tcp", "protocol": "tls", "copy_of": {"host": "172.16.0.10"}},
        {"host": "10.20.30.102", "port": 443, "transport": "tcp", "protocol": "tls", "copy_of": {"host": "172.16.0.11"}},
        {"host": "10.20.30.107", "port": 22, "transport": "tcp", "protocol": "ssh", "copy_of": {"host": "172.16.0.20"}},
        {"host": "10.20.30.109", "port": 443, "transport": "tcp", "protocol": "tls", "copy_of": {"host": "172.16.0.12"}},
    ],
}


def _item(id_, host, port, role, name, cls="present", type_=None):
    return {"id": id_, "class": cls, "layer": "wire", "subject": {"host": host, "port": port},
            "asset": {"role": role, "name": name, **({"type": type_} if type_ else {})}}


KEY = {"schema": "pqch.answer-key/1", "posture": [], "items": [
    _item("old-kex-p256", "172.16.0.10", 443, "key-establishment", "secp256r1"),
    _item("old-kex-p384", "172.16.0.10", 443, "key-establishment", "secp384r1"),
    _item("old-cert", "172.16.0.10", 443, "signature", "RSA", type_="certificate"),
    _item("new-kex-hybrid", "172.16.0.11", 443, "key-establishment", "X25519MLKEM768"),
    _item("new-cert", "172.16.0.11", 443, "signature", "ECDSA", type_="certificate"),
    _item("ssh-kex-dh14", "172.16.0.20", 22, "key-establishment", "DH-2048"),
    _item("ssh-kex-dh1", "172.16.0.20", 22, "key-establishment", "DH-1024"),
    _item("ssh-hostkey-dsa", "172.16.0.20", 22, "signature", "DSA"),
    _item("ssh-client-kex", "172.16.0.20", 22, "key-establishment", "sntrup761x25519", cls="out-of-reach"),
    _item("quiet-kex", "172.16.0.12", 443, "key-establishment", "X25519"),
]}
T = 1796418000.0     # inside the window below


def recording(tmp_path, *, extra_posture=""):
    d = tmp_path / "rec"
    logs = d / "zeek" / "a.pcap"
    logs.mkdir(parents=True)
    (d / "a.pcap").write_bytes(b"not parsed here: Zeek read it")
    (d / "window.json").write_text(json.dumps({
        "label": "T", "from": "2026-12-04T20:00:00Z", "to": "2026-12-04T22:00:00Z", "interface": "mirror0"}))
    row = lambda **kw: json.dumps(kw) + "\n"  # noqa: E731
    (logs / "posture.log").write_text(
        row(ts=T, uid="a", client="10.20.30.30", server="10.20.30.101", server_port=443, offered_groups=[23],
            server_ecdh_curve=23, version="TLSv12", cipher="TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", established=True)
        + row(ts=T + 1, uid="b", client="10.20.30.48", server="10.20.30.102", server_port=443, offered_groups=[4588, 29],
              server_key_share=4588, version="TLSv13", cipher="TLS_AES_256_GCM_SHA384", established=True)
        # before the window: a probe round that must not count
        + row(ts=T - 86400, uid="c", client="10.20.30.49", server="10.20.30.101", server_port=443, offered_groups=[24],
              server_ecdh_curve=24, version="TLSv12", cipher="TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", established=True)
        # a host the scope does not name, and a port it does not name on a host it does
        + row(ts=T, uid="d", client="10.20.30.30", server="10.20.30.10", server_port=443, server_key_share=29,
              version="TLSv13", established=True)
        + row(ts=T, uid="e", client="10.20.30.30", server="10.20.30.101", server_port=9443, server_key_share=29,
              version="TLSv13", established=True)
        + extra_posture)
    (logs / "servercert.log").write_text(
        row(ts=T, uid="a", client="10.20.30.30", server="10.20.30.101", server_port=443, position=0,
            subject="CN=old", issuer="CN=old", serial="0A", key_alg="rsaEncryption", key_type="rsa", key_length=2048,
            sig_alg="sha256WithRSAEncryption", sha256="ab" * 32))
    (logs / "ssh.log").write_text(
        row(**{"ts": T + 2, "uid": "s", "id.orig_h": "10.20.30.30", "id.orig_p": 50000, "id.resp_h": "10.20.30.107",
               "id.resp_p": 22, "kex_alg": "diffie-hellman-group14-sha1", "host_key_alg": "ssh-ed25519",
               "server": "SSH-2.0-OpenSSH_6.6.1p1"}))
    (logs / "sshoffer.log").write_text(
        row(ts=T + 2, uid="s", client="10.20.30.30", server="10.20.30.107", server_port=22, is_server=True,
            kex=["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "kex-strict-s-v00@openssh.com"],
            host_key=["ssh-dss", "ssh-ed25519"], enc=["aes128-ctr"], mac=["hmac-sha1"])
        # the client's own list is not the server's offer
        + row(ts=T + 2, uid="s", client="10.20.30.30", server="10.20.30.107", server_port=22, is_server=False,
              kex=["sntrup761x25519-sha512"], host_key=["ssh-rsa"], enc=[], mac=[]))
    return d


def read(tmp_path, **kw):
    run, summary = pcap.ingest(tmp_path, SCOPE, recording(tmp_path, **kw), hardware="test")
    events = list(run.ledger.events())
    from pqch.score import address_map

    return run, summary, events, shown.shown_items(project(events), KEY, address_map(SCOPE))


def test_a_recording_becomes_a_verifiable_run_confined_to_the_window_and_the_scope(tmp_path):
    _run, summary, events, _ = read(tmp_path)
    assert verify(events).ok
    head = events[0]["payload"]
    assert head["kind"] == "capture-pcap" and head["recording"]["files"][0]["sha256"]
    assert not (tmp_path / "runs" / "LATEST_CAPTURE").exists()      # not the estate's standing capture
    assert summary["outside_window"] == 1 and summary["other_hosts"] == 1
    assert summary["outside_scope"] == {"10.20.30.101:9443": 1}
    assert summary["silent_listeners"] == ["10.20.30.109:443"]
    finds = [e["payload"] for e in events if e["type"] == "finding.observed"]
    assert all((f["subject"]["host"], f["subject"]["port"]) in {(e["host"], e["port"]) for e in SCOPE["endpoints"]}
               for f in finds)
    assert not [f for f in finds if f["asset"]["name"] == "secp384r1"]         # the probe before the window


def test_each_keyed_item_is_selected_offered_encrypted_or_never_on_the_wire(tmp_path):
    _, _, _, s = read(tmp_path)
    state = {k: v["state"] for k, v in s.items()}
    assert state == {
        "old-kex-p256": "selected", "old-kex-p384": "none", "old-cert": "selected",      # TLS 1.2: all in clear
        "new-kex-hybrid": "selected", "new-cert": "encrypted",                          # TLS 1.3 hides the certificate
        "ssh-kex-dh14": "selected", "ssh-kex-dh1": "offered", "ssh-hostkey-dsa": "offered",
        "ssh-client-kex": "none",                                                       # a client's list is not an offer
        "quiet-kex": "none"}
    assert s["old-kex-p256"]["by_client"] == {"10.20.30.30": 1}
    assert s["new-kex-hybrid"]["by_client"] == {"10.20.30.48": 1}
    assert s["ssh-kex-dh1"]["by_client"] == {} and not s["quiet-kex"]["listener_seen"]
    # when a handshake first selected it, and from where: how long a passive tool must listen
    assert s["new-kex-hybrid"]["first_selected"] == "2026-12-04T21:00:01.000Z"
    assert s["new-kex-hybrid"]["first_selected_by"] == "10.20.30.48" and "first_selected" not in s["ssh-kex-dh1"]
    t = shown.tally(s)
    assert t["keyed"] == 10 and len(t["selected"]) == 4 and t["by_source"]["10.20.30.48"] == ["new-kex-hybrid"]


def test_a_stated_hash_must_be_the_files_and_an_unread_pcap_is_refused(tmp_path):
    d = recording(tmp_path)
    w = json.loads((d / "window.json").read_text())
    (d / "window.json").write_text(json.dumps({**w, "sha256": {"a.pcap": "00" * 32}}))
    with pytest.raises(ValueError, match="states sha256"):
        pcap.ingest(tmp_path, SCOPE, d)
    (d / "window.json").write_text(json.dumps(w))
    (d / "b.pcap").write_bytes(b"x")
    with pytest.raises(ValueError, match="has not been read"):
        pcap.ingest(tmp_path, SCOPE, d)


def _finding(host, port, type_, role, name, protocol="tls"):
    return {"layer": "wire", "subject": {"kind": "endpoint", "host": host, "port": port, "protocol": protocol},
            "asset": {"type": type_, "role": role, "name": name, "parameters": {}}}


def test_misses_are_given_by_cause_without_a_recording_and_by_what_was_shown_with_one(tmp_path):
    from pqch.score import address_map

    amap = address_map(SCOPE)
    # A passive tool's document: the TLS 1.2 listener without its curve, the SSH listener with what
    # one session chose, and nothing at all for the TLS 1.3 listener.
    doc = [_finding("10.20.30.101", 443, "protocol", "other", "TLS 1.2"),
           _finding("10.20.30.101", 443, "certificate", "signature", "RSA"),
           _finding("10.20.30.107", 22, "algorithm", "key-establishment", "DH-2048", "ssh")]
    row = {"missed": ["old-kex-p256", "old-kex-p384", "new-kex-hybrid", "new-cert", "ssh-kex-dh1", "ssh-hostkey-dsa",
                      "ssh-client-kex", "quiet-kex"], "remediated": []}
    plain = {(c["cause"], c.get("detail")): c["items"] for c in shown.causes(row, KEY, doc, amap)}
    assert plain[("out-of-reach", None)] == ["ssh-client-kex"]
    assert plain[("listener-absent", None)] == ["new-kex-hybrid", "new-cert", "quiet-kex"]
    assert plain[("fact-absent", "tls key-establishment, document gives the listener TLS 1.2")] == ["old-kex-p256", "old-kex-p384"]
    assert plain[("fact-absent", "ssh key-establishment")] == ["ssh-kex-dh1"]
    assert plain[("fact-absent", "ssh signature")] == ["ssh-hostkey-dsa"]

    _, _, _, s = read(tmp_path)
    split = {}
    for c in shown.causes(row, KEY, doc, amap, s):
        split.setdefault(c["cause"], []).extend(c["items"])
    assert split == {"shown-not-recorded": ["new-kex-hybrid", "old-kex-p256"],
                     "offered-not-selected": ["ssh-kex-dh1", "ssh-hostkey-dsa"],
                     "encrypted": ["new-cert"],
                     "never-on-the-wire": ["old-kex-p384", "quiet-kex"],
                     "out-of-reach": ["ssh-client-kex"]}
    # a remediated item is not a miss
    assert not shown.causes({"missed": ["quiet-kex"], "remediated": [{"item": "quiet-kex"}]}, KEY, doc, amap)


def test_a_window_that_names_its_clients_is_read_for_those_clients_only(tmp_path):
    d = recording(tmp_path)
    w = json.loads((d / "window.json").read_text())
    (d / "window.json").write_text(json.dumps({**w, "clients": ["10.20.30.48"]}))
    run, summary = pcap.ingest(tmp_path, SCOPE, d)
    from pqch.score import address_map

    s = shown.shown_items(project(list(run.ledger.events())), KEY, address_map(SCOPE))
    assert summary["clients"] == ["10.20.30.48"] and summary["other_clients"] >= 2
    assert s["new-kex-hybrid"]["state"] == "selected" and s["old-kex-p256"]["state"] == "none"
    assert s["ssh-kex-dh1"]["state"] == "none"          # the offer was made to a client this reading leaves out
