# domain-allowlist egress by server name

`allowedDomains` grants egress by name — "this sandbox may reach github.com and
nothing else". Firewalls cannot do that (rules match addresses, names
resolve to changing addresses), so fencr judges each connection by the
name the client itself puts in the tls handshake:

- setting it implies `egress = "closed"`; an explicit `egress = "open"`
  next to it is rejected, because a filtered road beside open egress is
  decoration
- the sandbox's resolver is the host's bridge address. There the egress proxy
  answers every A query with that same address and everything else with
  an empty answer, so no dns query leaves the host and every tls
  connection the guest opens lands on the host
- on 443 of the bridge address, which the firewall's nat table redirects to
  a high port the proxy binds on that address alone (2026-09-06: a host
  serving `*:443` itself left the proxy nothing to bind), the proxy reads
  the server name indication from the client hello, checks it against
  the allowlist,
  resolves the allowed name with the host's resolver, connects, and
  splices the bytes through unread. Nothing is decrypted and the guest
  holds no certificate authority
- the proxy unit denies private, link-local, multicast and other
  special-use destination ranges, so an allowed hostname cannot grant lan
  access by resolving to a private address (2026-09-18: every range but the
  sandbox's own subnet, which the unit must reach and the proxy refuses itself)
- the input chain admits only the proxy's two redirected ports
  from the bridge to the host; a raw address on 443 hits the closed
  forward chain

No proxy variables in the guest, no cooperation required: a tool that
ignores nothing and simply connects is judged the same as curl.

## limits, stated plainly

- tls only. Plain http, and any protocol that is not tls with a server
  name, has no road out. `allowedTCPDestinations` remains for addresses
- `*.github.com` does not match bare `github.com`; list both
- the allowlist names hosts, not paths or methods; a granted credential
  is where request-level scoping belongs (`credentials.md`)
- encrypted client hello hides the server name; such a connection has no
  name and is refused
- a client may say one name in the handshake and another inside the
  encrypted request. On a shared cdn address that reaches a different site
  than the allowlist named; the same holds for every sandbox that
  enforces by server name

## earlier shape, replaced

A per-sandbox tinyproxy on host loopback, reached over a vsock forward, with
`HTTP_PROXY`/`HTTPS_PROXY` exported into the guest. It enforced the
allowlist on the CONNECT hostname and worked only for tools that honor the
variables; everything else hit the closed firewall. Replaced because
enforcement by server name needs no cooperation and removes the proxy
variables, the vsock forward and tinyproxy.

## alternative considered

dnsmasq's `nftset=` can inject resolved addresses of allowlisted names
into an nftables set, giving transparent per-domain rules. Rejected:
shared cdn addresses make an accepted address far broader than the name
that resolved to it, and cache churn makes the firewall racy. The server name
names the destination explicitly on every connection.

## inbound and outbound grants

The public interface uses `inbound` and `outbound` instead of the earlier
`expose`, `hostPorts`, `egress`, `allowedDomains` and
`allowedTCPDestinations`. The enforcement mechanisms above are unchanged;
`resolveInstance` sorts the entries by kind into `internet`, `domains`,
`denied`, `hostPorts` and `destinations`, which the firewall and proxy
builders read (2026-09-10: the fields took the parser's names; they had
kept the old option names for a while).

`outbound` is one list of strings: domains mean TLS on 443, `host:<port>`
means host TCP access, `<ipv4[/prefix]>:<port>` means address-based TCP
access, and `internet` means public IPv4 and DNS. Each entry has one spelling,
without nested destination categories or a mixture of strings and attribute
sets. The distinction between proxy and firewall enforcement stays internal.

`internet` cannot accompany domain grants: public internet access makes those
restrictions ineffective and uses the host's resolver rather than the SNI
proxy's DNS answers. Host and address grants can accompany either mode.

## deny entries, 2026-09-10

`"!name"` refuses a name a wildcard grant would otherwise admit:
`[ "*.github.com" "!gist.github.com" ]`. The proxy checks the deny list
before the allowlist, and `fencr status` lists the entry with the
connections it refused. A deny no grant covers is rejected at evaluation
as a typo, and one equal to a grant as emptying it. The one rule for what a
pattern covers, case-insensitive, `*.x` never matching bare `x`, lives in
`covers` in `pkgs/domain.go`, one definition built into both the egress unit
and the command (2026-09-19: it was two, one per language, until the command
became go); `instance.nix` carries it a second time for evaluation-time
checks, where no go runs.

`inbound` is a list of integer guest TCP ports. It has no `from` field because
only host-to-guest access is supported; it does not publish ports externally.
SSH keys and credential grants retain their automatic access, and the CLI
shows those permissions alongside explicit grants. Raw secrets remain separate
because they deliver values into the guest rather than grant network access.

## 2026-09-11: the proxy and the credential proxy became one unit

`fencr-<sandbox>-egress.service` is now one go program doing both jobs: it
answers the dns, reads the client hello, and either splices an allowed
name onward as before or ends the tls itself for a credential's domain.
The unix socket between the two processes is gone, and with it the `kvm`
group on the unit and the runtime directory that held the socket. The
enforcement above is unchanged — the splice still never decrypts what it
carries. `credentials.md` holds the reasoning.

## 2026-09-11: the unit is the guest's resolver either way

An `"internet"` grant used to point the guest at systemd-resolved, which
fencr made listen on each sandbox's bridge address with
`DNSStubListenerExtra`. That was the one host service a guest could speak
to that fencr had not written: a large C daemon, shared with the host and
every other sandbox, one cache and one process for all of them, parsing packets
a guest chose. A sandbox could not be held to its own share of it — the EMFILE
bursts that took dns down on one host were this — and its queries appeared
in no journal fencr reads.

The unit now owns udp 53 for every sandbox that may resolve at all, tcp 53 where it relays, and
has two modes:

- with domain grants it answers every name with the bridge address, as
  before, because the client hello is what names the destination
- with an open grant there is no name to judge and the guest needs real
  addresses, so the query is relayed to `127.0.0.53` and the answer passed
  back, refused where it holds a special-use address: the stub answers from
  the host's `/etc/hosts`, split DNS and mDNS as well. `maxQueries` bounds what one sandbox can have in flight; past
  that its own queries are dropped, with the name in the journal, rather
  than the host's resolver being pushed over

`DNSStubListenerExtra` is gone and resolved is back on loopback only. The
tcp road is relayed too, since a truncated udp answer sends a resolver
there and the alternative is names that resolve nowhere.

This is not an allowlist and does not pretend to be: an open grant still
reaches any public address, and a guest that wants to exfiltrate has
simpler roads than dns. What it buys is that the guest talks to fencr's
code instead of the host's resolver, that one sandbox cannot starve another,
and that a dropped query is attributable.

## 2026-09-11: port 53 belongs to the sandbox's unit

Once the unit answers dns, a query to a resolver out on the internet is the
guest going around the cap and the journal. It does not take an adversary:
the guest's own resolved carries a fallback list of public servers and
switches to them when link dns stalls, which is exactly when the cap
matters. So the forward chain drops tcp and udp 53, logged as
`dns-blocked`, for every sandbox the unit resolves for.

- an explicit destination grant is accepted before the drop, so
  `"192.168.10.5:53"` still reaches a resolver of the operator's choosing
- a refused query appears in `fencr status` with the grant that would
  admit it, so this fails visibly rather than as a timeout with no cause
- a sandbox with no dns at all is untouched: there is nothing to go around

This stops accidents and sloppiness, not an adversary. Encrypted dns is tls
on 443 and looks like every other https connection, so an open grant cannot
prevent it. The mode where dns cannot be smuggled out is a domain
allowlist, where 443 itself is judged by name.

## 2026-09-18: the sandbox's own subnet is refused in the proxy

The bullet above credited the unit's deny list with the whole job. It cannot
do the whole job. `IPAddressDeny` carries the special-use ranges, but
`IPAddressAllow` has to carry `cfg.subnet` beside them: the unit listens on
the bridge address, and systemd's access lists do not distinguish the
direction of a connection, so admitting the guest to the unit's dns and tls
ports also admits the unit to dial that range. The two lists resolve by
longest prefix, so the sandbox's `/26` outranks the `10.0.0.0/8` it sits inside.
No deny list can cover it, however it is written.

So `egressConfig` carries `blocked`, the sandbox's own subnet, and `dialPublic`
refuses an allowed name resolving onto the bridge or the guest before it
connects. Until this, such a name was dialled and the guest's tls spliced to
whatever the host served on 443 — the nat redirect does not intervene, since
it matches `iifname "<bridge>"` and a host process reaching a local address
never arrives there.

That one range and no more. The rest stays at the socket layer, where the
deny list does enforce it and where a host's own `IPAddressAllow` carve-out
still counts — `checks/nixos-boot.nix` relies on exactly such a carve-out to
stand in for the public internet. A `blocked` that is empty or unparseable
fails the unit at startup rather than quietly restoring the old reach.

## 2026-11-29: crypto/tls reads the client hello

`sni.go` had its own client hello parser, and a credential's domain was
then read a second time by `crypto/tls` when the unit ended the tls. Two
parsers judged one hello, and the first took the first `server_name` it
found. `readClientHello` now runs `tls.Server` over the guest's bytes with
`GetConfigForClient` capturing the name and aborting the handshake, the
technique of `inetaf/tcpproxy`, reimplemented in a few lines. Every byte
`crypto/tls` read is replayed unchanged, to the splice or the terminator,
and nothing is written to the guest. `hostName` still restricts the name
before it reaches the journal.

Refused now, and read before: a duplicate extension of any type, two host
names in one `server_name`, a name with a trailing dot, a record over the
16 KiB tls allows, a first record whose version is not tls, a malformed
encrypted client hello extension, and a hello with any field `crypto/tls`
cannot decode, such as bytes after the extensions. Read now, and refused
before: a `server_name` whose list holds an entry of another name type
beside the host name, which `crypto/tls` skips.

An encrypted client hello is judged by the outer hello's public name, as
it was before; the limit above stating that such a connection has no name
was wrong.

## 2026-11-29: the screen reads every record that can carry an address

The relay screened A and AAAA records and nothing else. An HTTPS or SVCB
record carries `ipv4hint` and `ipv6hint`, so a guest asking for the HTTPS
record of a name in the host's split DNS learned the private address the
A screen would have refused. A test showed it passing.

A query for SVCB or HTTPS is now answered empty without asking, as AAAA
already was, and a client uses its A record. A relayed answer holding a
record whose data carries an address or a prefix the screen does not read
is refused whole, in any section: WKS, A6, APL, IPSECKEY, SVCB, HTTPS,
L32, L64 and AMTRELAY. So is an A or AAAA of the wrong length, which the
screen skipped while a parser reading its first bytes would not. Refusing
is the shape the A screen already has; parsing each format for its
addresses would be more parser where the inputs are chosen upstream.

Checked and left alone: an ANY answer is made of these same types and is
screened by them; names in CNAME, PTR, SRV, MX and the like are names, not
addresses, and resolve through the screen; TXT is free text. EUI48 and
EUI64 carry hardware addresses, not IP addresses. The options of an OPT
record are not read; whether resolved's stub ever answers with a client
subnet option, which carries a prefix, was not checked. A domain grant
never relays: every answer is built from the guest's own query.

## 2026-11-29: the parsers are fuzzed

Every byte the dns relay and the hello reader parse is chosen by the guest
or, for an answer, upstream, and the dns side is fencr's own wire parsing.
`fuzz_test.go` holds native go fuzz targets: every function reading a query,
the screen on raw answers, the screen on well-formed answers built with any
record of any type in any section, which must refuse exactly when one
holds an address it may not pass, reverse lookups of every prefix, and the
client hello, whose name must not depend on how tcp cut it. Their seeds run
in the package's check phase; fuzzing itself is run by hand. Two minutes
per target and then three found nothing in the code under test.

The relay judges only the first question, and a question it cannot walk,
such as a compressed name, is relayed rather than refused. resolved's stub,
the one upstream, does not answer a query with two questions and answers a
compressed name pointing into a label with FORMERR, measured against a
host's stub; so neither carries a lookup past the reverse screen today.
