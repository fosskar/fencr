# credentials

For current configuration, see [credentials and secrets](../credentials.md)
and the [MCP gateway](../mcp-gateway.md). The dated entries below record
previous designs as well as the reasons for changing them.

How a secret a sandbox needs reaches the place it is used without the sandbox ever
holding it. This is the history of that mechanism: two designs on one day,
what each was chosen for, and what turned the first into the second.
Nothing here is a rule.

## the two ways in, and what stays true across both

- `fencr.credentials.<name>` declares a credential once on the host: an
  `upstream` such as `https://api.anthropic.com`, the `header` it travels
  in, and the `secretFile` holding the raw header value.
  `fencr.sandboxes.<sandbox>.credentials` grants it to a sandbox by name. The sandbox's egress
  unit on the host injects the header; the value never exists
  inside the sandbox. An injected agent behind the proxy can still
  call the api and do damage with it during the session; it cannot steal
  the key for use elsewhere or leak it into logs and model context. Keys
  outlive sessions, capabilities do not
- `fencr.sandboxes.<sandbox>.secrets` is the second way, for a key a program must
  hold itself and only for that: host files copied into the sandbox's volatile
  `/run/agent-secrets`, mode 0400, fetched over vsock at boot. Removing it
  was considered on 2026-09-06 and rejected on the facts of one real agent:
  a Nostr signing key, a Matrix recovery key and a token for a service on
  the lan have no header to ride in. An http api key is never a `secrets`
  entry; it is a credential
- nothing on the host can borrow a credential: the only door is the sandbox's
  own bridge address, which the firewall opens to that sandbox alone. The unit
  denies private ranges, so an upstream name cannot resolve into the lan.
  An https upstream is tls the host originates
- `allow` entries scope a credential by method and path since 2026-09-10;
  every request it rides on is on record. Not yet: a credential shared by
  several sandboxes through one proxy process; a secret that must sit in a URL
  or a body rather than a header (issue 26); a value resolved from a
  command or a vault at use time rather than read from `secretFile` at
  unit start (issue 25)

## 2026-09-06, morning: a loopback port in the guest

The first design gave the guest one loopback port per credential,
`agentSandbox.credentials.<name>.port`, 14000 plus the credential's index,
speaking plain http through a vsock forward to the proxy. A payload module
pointed its client there, `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>`.

Chosen because the guest then held no certificate authority and nothing was
intercepted: the guest spoke plain http to loopback, the hop was vsock, the
host saw plaintext only for the credentials it was told about. Docker,
Daytona, Blaxel and Vercel substitute a placeholder inside https requests,
which means terminating tls on the host with an authority the guest trusts;
this design refused that at the cost of every client needing to be pointed
at the port.

What that cost turned out to be, on the first real payload: hermes takes a
base url per provider through its own environment variables and refuses a
provider without a key present, so the payload had to carry a table of
providers with their api roots and a placeholder key, and every further
client would need its own such table. The credential, declared once in
fencr, had to be described a second time on the guest side.

## 2026-09-06, evening: tls interception for the credential's domain

The design now in the code. The guest calls the credential's domain as it
would anywhere. Inside the sandbox the name resolves to the host through
`/etc/hosts`; on the bridge the egress proxy reads the server name from the
client hello and hands the connection to the sandbox's caddy on its unix
socket, which holds a certificate for each granted domain from a per-host
authority, ends the tls, replaces the header and sends the request on.

- one caddy per sandbox, `fencr-<sandbox>-credentials.service`, holding every credential
  granted to that sandbox. It began as one unit per sandbox and credential, so a
  bug in one proxy would expose one secret; dropped the same day, since
  the sandbox can use every credential granted to it anyway and the extra
  units separated nothing the sandbox could not reach. Two sandboxes never share a
  process
- one authority per host, `fencr-ca.service`, made on first use with
  openssl in `/var/lib/fencr/ca`, a directory root alone reads
  (2026-09-19: one per sandbox instead, `fencr-<sandbox>-ca.service` in
  `/var/lib/fencr/ca/<sandbox>`. A host-wide key was handed to every
  credential-holding sandbox's proxy while every guest trusted it, so a bug in
  any one proxy yielded a key the whole host accepts. Per-sandbox issuance
  is what Vercel, Docker, E2B and Daytona ship; none documents a shared
  one). The
  credential unit gets the root as systemd credentials and signs a
  certificate for each domain with it. A sandbox with a credential fetches
  the root certificate beside its secrets at boot and rebuilds the system
  trust store in `/run/fencr`: the store bundle with the authority
  appended, on every path the bundle sits on. Python's certifi and node
  carry bundles of their own, so `NIX_SSL_CERT_FILE` and
  `NODE_EXTRA_CA_CERTS` are set for sessions and services
- what a credential's `domain` is: the upstream's host by default. An
  upstream on host loopback has no name a sandbox could call, so it needs one
  set, `mcp.fencr` say, and the option refuses an ip or `localhost`
- the egress proxy runs for every sandbox with a credential. With
  `allowedDomains` it was already the guest's resolver and the road out;
  with a credential alone the guest keeps its own resolver and only the
  tls listener opens, in the sandbox's firewall and in the host firewall. The
  dns pinhole stays tied to `allowedDomains`. Both listeners sit on high
  ports of the bridge address that the firewall redirects 53 and 443 to, so
  a host serving `*:443` itself, as nixbox does, is no conflict
- the vsock forwards for credentials, the guest ports, the relay's unix
  target and `agentSandbox.credentials` went away. The guest contract
  carries `credentialDomains` instead
- accepted costs: the host reads every request to a credential's domain,
  and only those; a client that pins the upstream's real certificate cannot
  use a credential; a client that ignores both the system store and the two
  variables fails with a certificate error on that domain. A client that
  insists on a key still needs a placeholder, as it does behind Docker's
  and the others' proxies; that is the client's rule, not fencr's
- the boot check calls `https://api.test/` from the guest without
  `--insecure` and sees the header replaced; the authority is trusted
  without the test saying so

## 2026-09-10: what the proxy sees, it records and may refuse

The credential proxy ends the tls, so it holds each request in the clear
for the moment it forwards it. Two things followed from that, both
compared against Docker Sandboxes, Claude Code's sandbox and Coder's
`boundary`, which all sit in the same place:

- `fencr.credentials.<name>.allow` lists `"<methods> <path>"` entries,
  `"GET,HEAD *"`, `"POST /repos/*/pulls"`. The caddyfile renders one
  matcher and handle per entry and answers 403 itself for the rest, so a
  refused request never reaches the upstream. Empty keeps every request
  admitted. A github token can then open pull requests and read, and not
  delete a repository, whatever the token itself allows. For a model
  provider with one endpoint it changes nothing
- caddy's access log writes one json record per request to the journal,
  method, host, path and status, with request and response headers
  filtered out since the guest's own header sits there. `fencr status`
  aggregates them under "Credential requests". Before this the only trace
  was the egress proxy's `intercept <host>` line, which says a connection
  went in and nothing about what it carried

The same day the shell wrapper that read each secret into a
`FENCR_CREDENTIAL_<n>` environment variable went: caddy's `{file.<path>}`
placeholder reads the credential file at request time, strips the one
trailing newline a secret file carries, and `{$CREDENTIALS_DIRECTORY}` is
filled in when the caddyfile is parsed. The secret no longer sits in the
process environment.

## 2026-09-10: a rotated secretFile reaches the proxy

`LoadCredential` copies a credential's `secretFile` into the unit's
credentials directory once, when the proxy starts, so a token that expires
in an hour was unusable: the value stayed until someone restarted the unit.
Caddy already reads the credential per request (the `{file.}` placeholder
above), so the only thing frozen was that copy.

A `.path` unit watches every `secretFile` on the host and starts a oneshot
that runs `systemctl try-restart` on the credential proxies. Two units for
the host, not two per sandbox: a path unit can only start a unit, never restart
one, so something has to do the restarting, and rotation is rare enough
that one watcher for all of them beats a pair per sandbox. The cost is that
rotating one credential restarts the proxies of every sandbox that has one,
dropping their in-flight requests for the moment it takes.

The boot check writes a new value into the credential file and sees the
guest's next request carry it, with nothing restarted by hand.

Not yet: a value fetched at use time rather than read from a file — `gh auth token`, `op read`, an STS call (issue 25). systemd's `LoadCredential`
accepts an `AF_UNIX` socket as its source, so a socket-activated provider
would keep the value off disk and out of the store; the refresh interval
would then be systemd's, not fencr's.

## 2026-09-10: a placeholder the guest may carry

A payload had to invent a dummy key per provider, which is what sank the
first credential design (above: hermes needed "a table of providers with
their api roots and a placeholder key"). fencr now supplies one:
`placeholderOf` derives `fencr-<24 hex>` from the sandbox and the credential
name, so it is stable across rebuilds, differs per sandbox, and is no secret —
it may sit in the store. The guest gets it in
`agentSandbox.credentialPlaceholders`, and in an environment variable when
the credential names one with `guestEnv`.

What the proxy does with it: `uri replace <placeholder> {file …}` before
the reverse proxy, so a credential can ride in the query of an api that
takes no header. The header is still overwritten unconditionally, as
before, so nothing that works today changes.

Two limits, both measured rather than assumed:

- caddy's `uri replace` reaches the path and the query, not the body.
  Substituting inside a request body needs a handler caddy does not have;
  that is the rest of issue 26, and it decides whether the credential proxy
  stays caddy or becomes a second rust program
- a value with a space in it produces an invalid request line when it lands
  in a uri. The boot check saw the upstream answer 400 for
  `?key=Bearer fencr-api-token`. The placeholder in a uri is for uri-safe
  values; a header carries anything

Not taken yet: refusing to inject unless the placeholder is present. It
would mean a request the payload did not mark — a library's telemetry, a
stray call from an injected agent — no longer gets the credential for free.
It is not a boundary against the agent, which can read the placeholder from
its own environment, but it makes intent explicit and a misdirected
placeholder visible. It needs the matchers to carry a header condition
beside the `allow` entries, and it would refuse traffic that works today,
so it wants its own decision.

## 2026-09-11: one go program, and then one process

Caddy went. It was 85 MiB of closure and 25 MiB resident to terminate tls
and rewrite one header, and the body substitution the placeholder needed
was a handler it does not have. `pkgs/egress` is a go program whose whole
dependency tree is the standard library — `crypto/tls`, `crypto/x509` for
the certificate per domain, `httputil.ReverseProxy` — so it packages with
`vendorHash = null` like the rust ones, and its closure is 10 MiB. It does
what the caddyfile did, and what caddy could not: substitute inside a
request body, bounded at 1 MiB, larger or unmeasured bodies forwarded
untouched. `FlushInterval = -1` keeps server-sent events flowing, which an
mcp gateway needs.

Then the two proxies became one. The sandbox's connection used to cross a unix
socket from the egress proxy to the credential proxy; now one process
reads the client hello and either splices the connection onward or ends it
itself. What that removed is the point:

- no socket between two host processes, so no `Group = "kvm"` on the unit
  and no runtime directory to protect. The socket existed only because
  two processes had to meet
- one unit per sandbox, `fencr-<sandbox>-egress.service`, one journal, one process.
  `fencr status` reads one journal for both the connection verdicts and
  the credential requests
- little isolation was traded for it. Both units already denied every
  special-use range and both already reached the public internet, since an
  upstream is out there; the merged unit adds the guest's own subnet,
  which is where it listens

The cost is that a fault in the tls termination now sits in the same
process as the splice for every other name. The splice never parses what
it carries, so the blast radius is a crash, and `Restart = always` covers
that; a second process would not have made the parser safer.

## 2026-09-11: a secret with no file

`secretFile` required a path, so a value that lives in a password manager or
comes out of a command needed a cron job outside fencr writing a file —
exactly the glue fencr exists to remove. `secretCommand` takes the command
instead:

```nix
fencr.credentials.openrouter.secretCommand = [ "rbw" "get" "openrouter" ];
```

`LoadCredential=` accepts an `AF_UNIX` stream as its source, so the command
needs no file at all: a socket-activated resolver serves the value when a
sandbox's egress unit starts, and systemd puts it in that unit's credentials
directory. The same shape the guest's raw secrets already use over vsock.
`secretSourceOf` is the one place that knows whether a credential names a
file or a socket; `LoadCredential` cannot tell.

A first attempt wrote the value to a tmpfs file and had a path unit watch
it. That was a worse version of what the option replaces — it reintroduced
the file, and rotation meant restarting a unit invented for the purpose.
The socket has none of that: nothing is stored, so nothing is stale, and
restarting the sandbox's own egress unit resolves the value again.

What it costs, and it is a real cost: there is no last-known-good value. A
vault that is down or locked when the egress unit starts means the unit does
not start, rather than the sandbox quietly serving yesterday's token. Loud is the
right default for a credential, but it means an interactive vault is a poor
source — the command runs as a `DynamicUser` with no home and no session, so
sources that work are the non-interactive ones. A small static secret
bootstrapping a dynamic one is the expected shape.

The command runs in the resolver and never in the proxy. The process that
ends the guest's tls is reachable from the sandbox; giving it a fork and an exec
would put that primitive behind the network-facing parser.

No timer. A value a person rotates changes when they say so. An interval was
written and removed: polling a vault to discover nothing is noise, and the
number is a guess standing in for an expiry fencr cannot see. A token that
expires on its own wants the upstream's 401 as its trigger, which is a
different mechanism and its own decision.

## 2026-10-13: the mcp gateway left the credential rail

Until now a sandbox called `https://mcp.fencr/mcp/`, and its egress unit
ended the tls with a certificate from the sandbox's authority and injected
an `mcp-<name>` credential, a token `fencr-mcp-tokens.service` kept in
`/var/lib/fencr-mcp`, which told the gateway who was calling. That path
existed because the egress unit was already there. It also meant that
`mcp.enable` alone gave a sandbox an egress unit, an authority, the trust
relay and a rebuilt trust store, all for one host-local call.

The guest now reaches the gateway over vsock port 7
([#65](https://github.com/fosskar/fencr/issues/65)). Firecracker delivers
the connection to `/run/fencr-<name>/vsock_7`, in the run directory only the
sandbox's user enters, so the socket names the sandbox the way the secrets
and trust relays already rely on. The gateway holds one such socket per
sandbox and maps a request to its principal by the path uvicorn reports as
the scope's server. No token, no tls and no certificate. A guest loopback
port forwards to vsock because MCP clients speak http.

What it cost: MCP requests no longer appear in `fencr status`, so the
gateway logs each call itself; the client URL became
`http://127.0.0.1:8764/mcp/`; and the gateway itself now rejects paths
outside `/mcp/`, which the credential's `allow` used to do.

The guest reaching the gateway on the bridge address was rejected: a
firewall pinhole per sandbox, and a source address is a weaker identity than
a socket of its own.

## 2026-11-28: the mcp gateway in go

The gateway was the one Python program in fencr, and its closure was 271.7
MiB, `python3.withPackages [ mcp ]`. A good part of it worked around the
Python SDK: a task of its own held every downstream session because anyio
binds a cancel scope to the task that enters one, and the session cap read
the SDK's private registry because a session closed with DELETE stayed
there until the process ended
([#133](https://github.com/fosskar/fencr/issues/133)).

It is now Go on the official SDK, `github.com/modelcontextprotocol/go-sdk`,
with the same config and behaviour; its closure is 12.6 MiB. The SDK keeps a
handler per principal, counts a server's live sessions itself and drops a
session on DELETE, and a stdio backend is an `IOTransport` on the unix
socket. The gateway pins protocol version 2025-11-25 toward backends, the
last with the initialize handshake its reused sessions rest on, and opens
no standalone stream, since it forwards no server-initiated message.

What it cost: fencr's first third-party Go module, with its own dependencies
and a `vendorHash`, and session handling that follows the Go SDK where the
Python workarounds made assumptions. A Go gateway on the standard library
alone was the fallback; it would track sessions, SSE and version
negotiation itself while MCP's transport keeps changing.

## 2026-11-29: the authority signs credential domains alone

The egress unit's authority minted a certificate for whatever server name
the terminator handed it. Only routing kept that to credential domains:
`route` hands a connection to the terminator when its name is in the
intercept set, and every other name is spliced or refused. A change there,
or a hello read differently on the two paths, would have let the guest
obtain a certificate its own trust store accepts for any name.
`authority.certificate` now holds the intercept set itself and refuses
any other name, so the boundary does not rest on routing alone.
