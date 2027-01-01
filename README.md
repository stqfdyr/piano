# piano

A small, fast TLS relay for Emby servers.

piano sits on a VPS between Emby clients and an Emby server. It terminates TLS for a
public host name and relays API calls, images and media streams to the upstream over a
verified TLS connection, without exposing the upstream's address. Redirects are followed
inside the relay unless a site hands them to the client.

Status: early development.

## Install

Releases hold a static binary for x86-64 Linux (`x86-64-v2`, about 2009 onwards), service
files for systemd and OpenRC, and an install script:

```sh
V=0.8.0
gh release download v$V --repo stqfdyr/piano --pattern 'piano-*'
sha256sum -c piano-$V-x86_64-linux-musl.tar.gz.sha256
gh attestation verify piano-$V-x86_64-linux-musl.tar.gz --repo stqfdyr/piano
tar -xzf piano-$V-x86_64-linux-musl.tar.gz
sh piano-$V-x86_64-linux-musl/install.sh   # as root; --help lists the options
```

The first run writes an example `/etc/piano/piano.toml`. Edit it and run the script again:
it checks the configuration, gives the `piano` group read access to the certificate and key
(`--no-cert-access` leaves permissions alone) and prints how to start the service. The
daemon runs as the user `piano` with only `CAP_NET_BIND_SERVICE`.

## Configure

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

- `access.allow` lists who may connect; anyone else is disconnected before the TLS
  handshake. To serve every address, write `["0.0.0.0/0", "::/0"]`.
- The certificate must cover every site host. Connections for other names are refused.
- Upstreams are `https://` with a DNS name, and their certificates are always verified.
- `handoff = ["*.files.example.net"]` in a site sends clients to those hosts for media
  instead of relaying it; `follow` limits which hosts redirects are followed to.
  `*.<domain>` covers every name below the domain, not the domain itself.

Every setting is described in [`model.rs`](https://github.com/stqfdyr/piano/blob/main/crates/piano-config/src/model.rs);
`piano config show` prints the configuration with all defaults.

## Operate

| Command | Does |
|---|---|
| `piano config check` | Validates the configuration without starting anything |
| `piano status` | Shows sites, connections, media streams and problems |
| `piano reload` | Applies the configuration and certificates, or keeps the running ones on an error |
| `piano upgrade` | Switches to the installed binary without cutting media streams; also applies most settings a reload cannot |
| `piano doctor` | Checks files, permissions, ports and the TLS handshake with each upstream host |
| `piano probe SITE` | Walks a site as an Emby client does and times each step; `--login` includes playback |
| `piano log tail` | Shows the access log |

`piano help COMMAND` has the details; start and stop the daemon with the service manager.
Exit codes: 0 success, 1 failure, 2 usage or configuration error, 3 passed with warnings,
4 daemon not reachable.

To upgrade, run the new release's `install.sh`, then `piano upgrade` (OpenRC:
`rc-service piano upgrade`). The old binary stays as `/usr/local/bin/piano.prev`; to go
back, run the script with `--binary /usr/local/bin/piano.prev` and upgrade again. Delete it
once the new version works.

## Logs

The access log, `/var/log/piano/access.log`, has one JSON line per request with its
timings, outcome and upstream attempts. Diagnostics go to stderr. Both carry the request id
`rid`, which clients get as `X-Request-Id`, and have credentials replaced by `REDACTED`.

Clients may report playback problems with `POST /__piano/report`; see
[`report.rs`](https://github.com/stqfdyr/piano/blob/main/crates/piano-proxy/src/report.rs) for the
fields. Reports are not authenticated.

## Build

Requires Rust 1.100 (pinned in `rust-toolchain.toml`).

```sh
cargo xtask ci     # fmt, clippy, tests, dependency policy (needs cargo-deny)
cargo xtask dist   # static binary and release archive in target/dist/
cargo xtask deploy HOST (--release TAG | --local)   # install over ssh, upgrade, verify
```

## License

Apache-2.0. `third_party/pingora` is a trimmed fork of
[Cloudflare Pingora](https://github.com/cloudflare/pingora), also Apache-2.0; see
[`PATCHES.md`](third_party/pingora/PATCHES.md) for what was changed.
