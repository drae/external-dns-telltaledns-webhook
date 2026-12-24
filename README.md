# ExternalDNS webhook for TelltaleDNS

Lets [ExternalDNS](https://github.com/kubernetes-sigs/external-dns) manage the local records of a
[TelltaleDNS](https://github.com/paimonsoror/telltaledns) server through its REST API. TelltaleDNS can run
anywhere the cluster can reach. Nothing has to run on it besides TelltaleDNS itself.

It can do the same for [DNSWeaver](https://github.com/maxfield-allison/dnsweaver), which names Docker containers. See
[DNSWeaver](#dnsweaver).

Tested with ExternalDNS 0.24.0, DNSWeaver 3.6.1 and TelltaleDNS 0.14.0.

## Install

The webhook runs as a sidecar of the official ExternalDNS Helm chart, so it has no chart of its own.
[`examples/flux`](examples/flux) has a complete Flux setup. Images are published as
`ghcr.io/drae/external-dns-telltaledns-webhook`, for amd64 and arm64.

It needs a TelltaleDNS API token of kind `agent` with the scopes `config:read` and `config:write:records`. Create it
under **Settings → API tokens**, or signed in as an administrator with `POST /api/v1/tokens`:

```json
{"name": "external-dns", "kind": "agent", "scopes": ["config:read", "config:write:records"]}
```

The token can change any local name: `DOMAIN_FILTER` is a limit of this webhook, not of the token. TelltaleDNS serves
its API over plain HTTP unless you turn on TLS. With a self-signed certificate, set `TELLTALE_CA_FILE`.

TelltaleDNS keeps the records, users and tokens made through its API in its `data_dir`. Put that on persistent storage.
On OpenWrt the default is in RAM.

## DNSWeaver

Run the image next to DNSWeaver with `MODE=dnsweaver`, and use DNSWeaver's `webhook` provider.
[`examples/dnsweaver`](examples/dnsweaver/docker-compose.yaml) has both. The TelltaleDNS token is the same kind as above.

- Give every DNSWeaver that shares a TelltaleDNS its own `DNSWEAVER_INSTANCE_ID`. Without one they delete each other's
  names.
- `DNSWEAVER_TARGETS` lists the addresses names may point at, normally the `TARGET` of the DNSWeaver provider. The
  webhook refuses any other target, and refuses to change a name that already points somewhere else. When the address
  of a host changes, keep the old one in the list until DNSWeaver has moved its names.
- DNSWeaver marks its names with TXT records (`_dnsweaver.<name>`). It reads them back when it starts, and removes the
  names of containers that went away in the meantime.
- A, AAAA and CNAME records are supported.
- The webhook has no authentication. Only DNSWeaver should be able to reach its port, so don't publish it.

## Settings

All settings are environment variables. Set `TELLTALE_URL`, and one of `TELLTALE_TOKEN` and `TELLTALE_TOKEN_FILE`.

| Variable | Default | |
| --- | --- | --- |
| `MODE` | `external-dns` | Who it works for: `external-dns` or `dnsweaver` |
| `DNSWEAVER_TARGETS` | | Comma-separated targets DNSWeaver may use. Required with `MODE=dnsweaver` |
| `TELLTALE_URL` | | Root of the TelltaleDNS web UI, such as `http://192.0.2.1:8053` |
| `TELLTALE_TOKEN` | | The API token |
| `TELLTALE_TOKEN_FILE` | | A file with the token, read again for every request |
| `TELLTALE_CA_FILE` | | Extra CA certificates in PEM format |
| `TELLTALE_TLS_SKIP_VERIFY` | `false` | Accept any certificate |
| `TELLTALE_TIMEOUT` | `10s` | Limit for one API request |
| `DOMAIN_FILTER` | | Comma-separated domains to manage. Empty means all |
| `EXCLUDE_DOMAIN_FILTER` | | Comma-separated domains to leave out |
| `REGEX_DOMAIN_FILTER`, `REGEX_DOMAIN_EXCLUSION` | | The same as regular expressions, instead of the lists |
| `DRY_RUN` | `false` | TelltaleDNS checks changes but doesn't apply them |
| `LOG_LEVEL` | `info` | |
| `LOG_FORMAT` | `text` | `text` or `json` |
| `WEBHOOK_ADDR` | `127.0.0.1:8888` | Where ExternalDNS or DNSWeaver connects. It has no authentication |
| `METRICS_ADDR` | `:8080` | Serves `/healthz`, `/readyz` and `/metrics` |

## Behaviour

- Supported types are A, AAAA, CNAME, MX, PTR, SRV and TXT. For types other than A, AAAA and CNAME, add
  `managedRecordTypes` to the chart values.
- Use the `txt` registry with `txtPrefix: k8s.%{record_type}.`. Without a prefix, a CNAME and its ownership record can
  share a name, which DNS doesn't allow. With a prefix such as `k8s.`, the ownership record of `example.com` itself is
  `k8s.a-example.com`. A `DOMAIN_FILTER` of `example.com` leaves that out, so ExternalDNS would never remove the record.
- Records defined in TelltaleDNS's config files are never changed. Other record types on a managed name are kept.
- TelltaleDNS limits how fast it accepts writes. A sync stops after 12 seconds, because ExternalDNS gives up after
  15, and the next one continues. ExternalDNS logs an error for each unfinished round, which is normal for a large
  first sync.

## Development

`make test`, `make lint` and `make e2e`. The last one needs Docker, and runs the real ExternalDNS,
DNSWeaver and TelltaleDNS.
[mise](https://mise.jdx.dev) installs the tools.

Pushing a tag such as `v0.1.0` runs all checks, publishes the image and creates a GitHub release.

## License

[MIT](LICENSE)
