# piano

A small, fast TLS relay for Emby servers.

piano sits on a VPS between Emby clients and an Emby server, terminates TLS for a
public host name and relays every request — API calls, images and media streams — to
the upstream server over a verified TLS connection. The upstream address is never
exposed to clients.

Status: early development.

## Releases

Each `v*` tag is built by the release workflow into
`piano-VERSION-x86_64-linux-musl.tar.gz` (the binary, the service files and the install
script) with a `.sha256` file and a build provenance attestation:

```sh
gh release download v0.8.0 --repo stqfdyr/piano --pattern 'piano-*'
sha256sum -c piano-0.8.0-x86_64-linux-musl.tar.gz.sha256
gh attestation verify piano-0.8.0-x86_64-linux-musl.tar.gz --repo stqfdyr/piano
```

The binary is static, built for `x86_64-unknown-linux-musl` with
`target-cpu=x86-64-v2`, so it runs on any x86-64 Linux host from about 2009 onwards.

## Build

Requires Rust 1.100 (pinned in `rust-toolchain.toml`).

```sh
cargo xtask ci     # fmt, clippy, tests, dependency policy (needs cargo-deny)
cargo xtask dist   # static binary and release archive in target/dist/
cargo xtask deploy HOST (--release TAG | --local) [--instance NAME]
                   # install on HOST over ssh, piano upgrade, verify
```

`deploy --release` installs a GitHub release (checked as above, needs `gh`), also an
older one to go back; `--local` builds with `dist` first.

## Configure

`/etc/piano/piano.toml`:

```toml
[tls]
cert = "/etc/letsencrypt/live/media.example.com/fullchain.pem"
key  = "/etc/letsencrypt/live/media.example.com/privkey.pem"

[access]
allow = ["203.0.113.7", "2001:db8:1:2::/64"]

[[site]]
host     = "media.example.com"
upstream = "https://emby.example.net"
```

- `listen` defaults to `[::]:443`.
- `access.allow` lists the client addresses and networks that may connect; anyone else
  is disconnected before the TLS handshake. It must not be empty: to serve every
  address, write `allow = ["0.0.0.0/0", "::/0"]` (`config check` warns about it).
  IPv4 clients of a dual-stack listener match IPv4 entries. `access.loopback` (default
  `true`) also lets loopback addresses in, which is how `piano probe` reaches the relay.
- Redirects from the upstream are followed inside the relay. A site's
  `handoff = ["*.files.example.net"]` sends clients to those hosts for media instead;
  `follow` limits which hosts are followed at all. Entries are exact names or
  `*.<domain>`, which covers every name below the domain but not the domain itself.
  Where both lists match a host, the more specific entry wins.
  `piano status` warns when a site with `handoff` still relays media from a host it
  does not list.
- The certificate must cover every site host. Connections without SNI, or for a host
  that is not a site, are refused during the TLS handshake.
- Upstreams must be `https://` with a DNS name, and not a site host of this relay on
  443 or a port it listens on; certificate verification is always on.
  Extra trust anchors can be added with `[upstream] extra_roots = ["/path/ca.pem"]`;
  each file holds one or more PEM `BEGIN CERTIFICATE` sections, and they are added to the system roots,
  not substituted for them.

## Run

```sh
piano config check     # validate without starting anything
piano run              # run in the foreground (the service runs this)
piano version
```

Send `SIGHUP` to reload the configuration file: certificates, the allow list and sites
are replaced together, or not at all if the new file has an error (the error is
logged). Requests in progress finish with the configuration they started with.
Settings read only at startup (`server`, `[limits]`, `control.socket`, `traffic.file`,
`upstream.extra_roots`) are reported by the reload; `piano upgrade` applies them without
cutting streams, except `control.socket`, which changes only with a restart.

Exit codes: 0 success, 1 runtime error, 2 usage or configuration error, 3 `config
check` passed with warnings.

## Install as a service

`contrib/` holds a systemd unit, an OpenRC script and a logrotate file;
`contrib/install.sh` installs them with the binary. As root, from the unpacked
release archive:

```sh
tar -xzf piano-0.8.0-x86_64-linux-musl.tar.gz
sh piano-0.8.0-x86_64-linux-musl/install.sh
```

It creates the `piano` user, installs `/usr/local/bin/piano`, the service and
`/etc/logrotate.d/piano`, and on the first run writes an example
`/etc/piano/piano.toml`. Edit that and run the script again: it checks the
configuration and lets the `piano` group read the certificate and key files named in
it (and enter the directories above them; certbot keeps a key's group when it renews
the key). `--no-cert-access` leaves file permissions alone. The script neither enables
nor restarts the service; it prints what to run next.

The daemon runs as `piano` with only `CAP_NET_BIND_SERVICE`; the systemd unit adds
the usual sandboxing (read-only system, private `/tmp`, a system call filter).

- **Upgrade**: run the script with the new binary, then `piano upgrade` (OpenRC:
  `rc-service piano upgrade`). The new process takes the listening sockets over; the
  old one finishes its media streams, for `server.drain_timeout` at most. The binary
  replaced stays as `/usr/local/bin/piano.prev`: to go back, run the script with
  `--binary /usr/local/bin/piano.prev` and upgrade again. Delete it once the new
  version works; `cargo xtask deploy` does so itself.
- **Stop**: `systemctl stop piano` or `rc-service piano stop` run `piano stop`, which
  waits for the daemon and an old process still draining.
- **Reload**: `systemctl reload piano` or `rc-service piano reload`; a configuration
  error is printed and the running configuration stays.
- A second OpenRC instance (for example on another port): `install.sh --instance NAME`
  adds `piano.NAME` reading `/etc/piano/NAME.toml`, which needs its own
  `control.socket`, `log.access` and `traffic.file`.

## Probe a site

`piano probe` walks a site as an Emby client does and times each step, through the
relay on this host (its first listening address, over loopback):

```sh
piano probe media.example.com           # server info
piano probe media.example.com --login   # also libraries, latest item, its image,
                                        # playback info and the first MiB of its stream
piano probe media.example.com --direct --ua EmbyMini/0.1.0 --ua Mozilla/5.0
```

`--login` takes the account from `PIANO_PROBE_USER` and `PIANO_PROBE_PASSWORD`, or
from two lines on standard input; it is never printed, and the probe logs out at the
end. It logs in with the first `--ua`, and with the next one when the upstream refuses
a User-Agent (403) rather than the account. `--direct` goes to the upstream itself,
without the site's rules, to see what the upstream does with each `--ua`: redirects
pass as a client follows them, and a stream URL on another host is read from that
host. Upstreams may refuse User-Agents they do not know, including the default
`piano/<version>`. Through the relay a step also fails when an answer names the
upstream or the stream is on another host; a stream the relay hands off to one of the
site's `handoff` hosts is read from that host, as a player does. Exit code 0 when
every step passed, 1 otherwise, 2 when the configuration or the site name is wrong.

## Check the setup

```sh
piano doctor
```

checks what `piano status` cannot see: the configuration and certificate, whether the
service user (the running daemon's, else `--user`, default `piano`) can read the
configuration, certificate and key and write the log, state and socket directories,
who holds the listening ports, whether the configuration, certificate files or
binary on disk changed after the daemon loaded them, and whether every upstream host
(aliases, mounts and exact `follow` and `handoff` names included) completes a TLS
handshake. The binaries compared with the running one are the file now at the path
the daemon started from, which `piano upgrade` runs, and the one running `piano
doctor` when it is another file (or the daemon's path cannot be read). Access is
judged by permission bits alone: ACLs, SELinux and AppArmor are not consulted. Exit
code 0, 3 with warnings, 1 with errors, 2 when the configuration does not load.

## Logs

```toml
[log]
access = "/var/log/piano/access.log"   # "" turns the access log off
level  = "info"                        # error | warn | info | debug | trace
```

- **Access log**: one JSON line per request (a websocket when it closes) with the site,
  client, path, status, bytes, timings, how the request ended (`end`: `ok`,
  `client_closed`, `connect_failed`, `redirect_refused`, ...) and every upstream
  attempt (`up`: host, address, pooled or new connection, connect time, status or
  error). Rotate it with logrotate and send `SIGUSR1` in `postrotate` to reopen it.
- **Diagnostic log** on stderr: `<UTC time> <LEVEL> <target>: <message> key=value ...`.
  ERROR needs an operator, WARN is a handled failure (for example a failed request),
  INFO is lifecycle. `--log-level` overrides the configured level.
- Each request carries a `rid` and each connection a `cid`; diagnostic records about a
  request carry the same `rid=`, so the two logs can be joined.
- Every response to a request the relay took in (all but those pingora refuses before
  the relay sees them, such as a malformed head) tells the client its `rid` in
  `X-Request-Id`, and adds `relay;dur=<ms>` to `Server-Timing`: the time from reading the request head to having
  the response head ready, waiting for the upstream included. A client that logs both
  can point at the exact access log line, and tell time spent behind the relay from time
  spent between the relay and itself.
- Clients may report what the viewer saw with `POST /__piano/report`, a JSON object of
  at most 1 KiB: `{"v":1,"kind":"stall","rid":"<X-Request-Id>","item":"123","ms":6200,
  "pos":1234,"cause":"buffer","kbps":180,"flags":["paused"]}` (`kind` is `start` with
  `ms` to first frame, `stall` with `ms` and `cause` `buffer` or `seek`, or `fail` with
  a short `why`). The relay answers 204 itself and writes the checked report into that
  request's access log line as `report`; nothing is forwarded upstream. Reports are not
  authenticated: any client the relay admits can send one, naming any request id.
- Credentials are always removed: values of parameters and headers named `api_key`,
  `apikey` or ending in `token` or `authorization` become `REDACTED` in both logs,
  including the request headers printed at the `debug` level.
- Failed TLS handshakes and connections refused by `access.allow` are reported at
  most once a minute, followed by a count.

## License

Apache-2.0. `third_party/pingora` is a trimmed fork of
[Cloudflare Pingora](https://github.com/cloudflare/pingora), also Apache-2.0; see
`third_party/pingora/PATCHES.md` for what was changed.
