# What a recording showed, read offline (`zeek -C -r <pcap> shown.zeek`): posture.zeek's record of
# every TLS handshake, and two more logs for what crosses in clear beside it.
#   servercert.log  the certificate chain a server sent where a passive reader can see it (TLS 1.2
#                   and earlier; in TLS 1.3 the Certificate message is encrypted and nothing is written)
#   sshoffer.log    each side's KEXINIT lists: what an SSH server OFFERS, whichever one a client picks
# A recording is finite, so nothing rotates: each log is complete when Zeek exits.
@load ./posture

redef Log::default_rotation_interval = 0secs;

module Shown;
export {
  redef enum Log::ID += { CERT_LOG, OFFER_LOG };
  type CertInfo: record {
    ts: time &log;
    uid: string &log;
    client: addr &log;
    server: addr &log;
    server_port: port &log;
    position: count &log;                 # 0 is the leaf
    subject: string &log &optional;
    issuer: string &log &optional;
    serial: string &log &optional;
    key_alg: string &log &optional;
    key_type: string &log &optional;      # rsa, ecdsa, dsa, as Zeek names it
    key_length: count &log &optional;
    curve: string &log &optional;
    sig_alg: string &log &optional;
    not_before: time &log &optional;
    not_after: time &log &optional;
    sha256: string &log &optional;
  };
  type OfferInfo: record {
    ts: time &log;
    uid: string &log;
    client: addr &log;
    server: addr &log;
    server_port: port &log;
    is_server: bool &log;
    kex: vector of string &log;
    host_key: vector of string &log;
    enc: vector of string &log;
    mac: vector of string &log;
  };
}

global cert_written: set[string];

event zeek_init() {
  Log::create_stream(Shown::CERT_LOG, [$columns=CertInfo, $path="servercert"]);
  Log::create_stream(Shown::OFFER_LOG, [$columns=OfferInfo, $path="sshoffer"]);
}

function write_chain(c: connection) {
  if ( c$uid in cert_written || ! c?$ssl || ! c$ssl?$cert_chain ) return;
  local wrote = F;
  for ( i in c$ssl$cert_chain ) {
    local f = c$ssl$cert_chain[i];
    if ( ! f?$x509 ) next;
    local x = f$x509$certificate;
    local r: CertInfo = [$ts=network_time(), $uid=c$uid, $client=c$id$orig_h, $server=c$id$resp_h,
                         $server_port=c$id$resp_p, $position=i, $subject=x$subject, $issuer=x$issuer,
                         $serial=x$serial, $not_before=x$not_valid_before, $not_after=x$not_valid_after];
    if ( x?$key_alg ) r$key_alg = x$key_alg;
    if ( x?$key_type ) r$key_type = x$key_type;
    if ( x?$key_length ) r$key_length = x$key_length;
    if ( x?$curve ) r$curve = x$curve;
    if ( x?$sig_alg ) r$sig_alg = x$sig_alg;
    if ( f$x509?$fingerprint ) r$sha256 = f$x509$fingerprint;
    Log::write(Shown::CERT_LOG, r);
    wrote = T;
  }
  if ( wrote ) add cert_written[c$uid];
}

event ssl_established(c: connection) &priority=5 { write_chain(c); }
event connection_state_remove(c: connection) &priority=5 { write_chain(c); }

event ssh_capabilities(c: connection, cookie: string, capabilities: SSH::Capabilities) {
  local enc = capabilities$is_server ? capabilities$encryption_algorithms$server_to_client
                                     : capabilities$encryption_algorithms$client_to_server;
  local mac = capabilities$is_server ? capabilities$mac_algorithms$server_to_client
                                     : capabilities$mac_algorithms$client_to_server;
  Log::write(Shown::OFFER_LOG, [$ts=network_time(), $uid=c$uid, $client=c$id$orig_h, $server=c$id$resp_h,
                                $server_port=c$id$resp_p, $is_server=capabilities$is_server,
                                $kex=capabilities$kex_algorithms, $host_key=capabilities$server_host_key_algorithms,
                                $enc=enc, $mac=mac]);
}

# posture.zeek keeps only the handshake logs (at priority -10); these two are handshake logs, so they
# are switched back on after it.
event zeek_init() &priority=-11 {
  Log::enable_stream(Shown::CERT_LOG);
  Log::enable_stream(Shown::OFFER_LOG);
}
