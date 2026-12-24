# wyga/ingress/traefik

Renders a [Traefik](https://traefik.io/) ingress configuration (static + dynamic)
from a declarative policy and installs the `traefik-ingress` package.

All configuration lives under `setup.ingress.traefik` in the host policy and is
exposed to the templates as `IngressConfig` after being processed by the
`process_ingress_config` filter (`filter_plugins/ingress.py`).

```yaml
setup:
  ingress:
    traefik:
      log: error
      provider:
        file:
      entrypoint:
        http:  default
        https: default
      acme:
        http: true
      vhost:
        - url: http2s://example.com
          config:
            upstream: http://10.0.0.10:8080
```

---

## Entrypoints

`entrypoint` is a **map** of named entrypoints. The model is **replacement**:

- If `entrypoint` is **omitted**, the defaults are used:
  `http` on `:80` and `https` on `:443`.
- If `entrypoint` is **present**, it is the complete set. To disable the public
  `https`, simply do not list it.

```yaml
entrypoint:
  http:  { type: http }
  https: { type: https }
  vpn:   { type: http,  bind: 100.100.200.200 }
  vpns:  { type: https, bind: 100.100.200.200 }
```

### Per-entrypoint keys

| key        | required | default                  | meaning |
|------------|----------|--------------------------|---------|
| `type`     | yes      | -                        | `http` or `https`. Decides TLS/http3 handling. |
| `address` / `bind` | no | `""` (empty)         | Bind address. Empty -> `:PORT` (listens on IPv4 **and** IPv6). `0.0.0.0` -> IPv4 only. |
| `port`     | no       | `80` (http) / `443` (https) | Listen port. |
| `default`  | no       | `false`                  | Marks the entrypoint as `asDefault` (used by routers without an explicit entrypoint, e.g. docker label routing). Only rendered when `true`. |
| `http3`    | no       | `true`                   | Enables HTTP/3 (https-type only). Set `false` to disable. |
| `redirect` | no       | -                        | Redirect to another entrypoint (see below). |

`address` accepts the alias `bind`.

### `default` shorthand

`http: default` / `https: default` expand to the built-in defaults for that
name. Only `http` and `https` have a built-in default.

```yaml
entrypoint:
  http:  default          # -> { type: http,  address: "", port: 80,  redirect: https:1 }
  https: default          # -> { type: https, address: "", port: 443, default: true }
  vpns:  { type: https, bind: 100.100.200.200 }
```

### asDefault

`asDefault` is rendered **only** as `asDefault: true`, and only when `default`
resolves to true. The built-in `https` entrypoint has `default: true`; everything
else defaults to `false` unless you set `default: true` explicitly. If no
entrypoint is marked default, Traefik falls back to using all of them.

### Entrypoint redirect

A `redirect` on an entrypoint emits a Traefik `http.redirections` block. Compact
syntax: `<target-entrypoint>[:<priority>]`.

```yaml
entrypoint:
  http:  { type: http, redirect: https }      # redirect to entrypoint https
  vpn:   { type: http, redirect: vpns:1 }      # redirect to vpns, router priority 1
  https: { type: https }
  vpns:  { type: https, bind: 100.100.200.200 }
```

- No priority -> the `priority` field is omitted -> Traefik default (MaxInt-1,
  the redirect catches everything).
- `:N` -> low priority, so explicit routers on the http entrypoint win (e.g. the
  ACME HTTP-01 challenge). This is why the **built-in** `http` entrypoint ships
  with `redirect: https:1`.
- The full form `redirect: { to: vpns, priority: 1 }` is also accepted.
- The redirect target must be a defined entrypoint (validated).

The redirect is **explicit only** - there is no global `http2https` flag and the
docker feature does not auto-inject it. A gateway host that needs http->https
adds the redirect on its `http` entrypoint (the default already does).

---

## Providers

### file

```yaml
provider:
  file:
    watch: false        # default false
```

Enables the file provider that serves the rendered dynamic config (vhosts,
redirects, middlewares, static TLS certificates, TLS options). Required for
vhosts and `tls.certificates`.

### docker

```yaml
provider:
  docker:
    endpoint: unix:///var/run/docker.sock   # default
    exposedByDefault: false                  # default (forced true when feature expose.vhost is on)
    feature:
      - expose.vhost
```

| key               | default                       | meaning |
|-------------------|-------------------------------|---------|
| `endpoint`        | `unix:///var/run/docker.sock` | Docker socket. |
| `exposedByDefault`| `false`                       | Honoured only when `feature: expose.vhost` is **not** set (the feature forces `true`). |
| `feature`         | -                             | List of opt-in features. |

A bare `docker:` keeps Traefik defaults (only containers with
`traefik.enable=true`, no custom rule), so existing docker hosts are unchanged.

#### feature: expose.vhost

Opt-in label-based routing adapted from local-gateway. When enabled:

- `exposedByDefault` is forced to `true`,
- a `defaultRule` derives the router rule from the container's `expose.vhost`
  label,
- `constraints` limits exposure to containers carrying `traefik.enable` or
  `expose.vhost`.

Container label syntax (`expose.vhost`, comma-separated):

| label value           | rule |
|-----------------------|------|
| `app.example.com`     | `Host(app.example.com)` |
| `*.example.com`       | `HostRegexp(^<label>.example.com$)` - any subdomain |
| `costam-*.example.com`| `HostRegexp(^costam-<label>.example.com$)` |
| (no `expose.vhost`)   | falls back to `Host(<container name>)` (Traefik's native default) |

`*` matches a label segment (`[0-9a-z][0-9a-z-]*`); the prefix is literal. A
container may list several hosts: `expose.vhost: a.example.com,*.b.example.com`.

---

## Vhosts

`vhost` is a list of routes. Each entry has a top-level `url` and a `config`.

```yaml
vhost:
  - url: http2s://example.com
    config:
      upstream: http://10.0.0.10:8080
```

`url` scheme:

| scheme    | behaviour |
|-----------|-----------|
| `http://` | served on http only |
| `https://`| served on https (TLS) only |
| `http2s://`| served on both; http redirects to https (covers `http://` + `https://`) |

### config keys

| key        | meaning |
|------------|---------|
| `upstream` / `backend` | Backend. String URL (`http://host:port`) or `{ servers: [ { url, weight } ], health: { path, interval, timeout, host } }`. `upstream` and `backend` are aliases; use one. |
| `san`      | TLS SAN list. Defaults to the host(s) from `url`. |
| `tls`      | Cert resolver name (an ACME provider name, or `http`, or `none`). Defaults to `http` if the http resolver exists, else `none`. |
| `via`      | Entrypoint(s) this vhost is served on (string or list). Overrides the default `http`/`https` selection (see below). |
| `redirect` | Additional hostnames that 301 to this vhost's canonical host. |
| `auth`     | `basic: <user set>`: HTTP basic auth in front of the backend. Users come from `confidential.ingress.auth.basic.<user set>`. Not on redirect-only vhosts. |
| `allow`    | Source addresses allowed to reach the vhost: a set name from `setup.ingress.allow`, or a list of set names and IP addresses/CIDRs. Others get 403. See [allow](#allow-ip-allowlist). |

### auth (basic auth)

```yaml
vhost:
  - url: https://agent.example.com
    config:
      upstream: http://10.0.0.5:8611
      auth:
        basic: agents
```

```yaml
confidential:
  ingress:
    auth:
      basic:
        agents:
          - "agent:$2y$05$..."     # htpasswd lines (bcrypt, apr1 or sha1)
```

The run fails when the user set is missing or empty. Several vhosts may share
one set.

### allow (IP allowlist)

Named address sets live in `setup.ingress.allow`, outside the `traefik`
branch, so a set in `default.yaml` does not enable the ingress on any host.
Sets from `default.yaml` and the host policy are merged by name; a host set
with the same name replaces the default one.

```yaml
setup:
  ingress:
    allow:
      tailnet: 100.64.0.0/10          # a string or a list
      office:
        - 203.0.113.0/24
        - "2001:db8::/32"
    traefik:
      vhost:
        - url: http2s://internal.example.com
          config:
            upstream: http://10.0.0.5:8080
            allow: tailnet
        - url: http2s://partner.example.com
          config:
            upstream: http://10.0.0.6:8080
            allow: [ tailnet, office, 198.51.100.7 ]
```

- Every set renders `allow-<set>` (`ipAllowList`) in `runtime/config.yaml`,
  for http and for tcp, used or not. Docker containers use it by label:
  `traefik.http.routers.<router>.middlewares=allow-tailnet@file`.
- `allow` naming one set uses `allow-<set>@file`. A list renders its own
  `allow-<vhost id>` with the sets expanded.
- An entry that parses as an IP address or CIDR is an address; any other entry
  is a set name. An unknown set name, an empty list or a set entry that is not
  an address fails the run.
- `allow` comes first in the vhost chain, before redirects and auth: a
  source outside the list gets 403, not a redirect.
- The check sees the address of the connection. Behind a proxy that address
  is the proxy's.

### via (entrypoint selection)

By default a vhost is served on `http` and/or `https` (from the url scheme).
`via` overrides which entrypoints are used; the url scheme still decides the
router shape (http vs https). The named entrypoints are partitioned by `type`.

```yaml
vhost:
  - url: https://internal.vm        # served only over VPN
    config:
      via: vpns
      upstream: http://10.0.0.5:8080
```

Validation: every name in `via` must be a defined entrypoint, and the vhost must
have an entrypoint matching its scheme (e.g. an https url needs an https-type
entrypoint in `via`).

---

## Redirects

### Pure redirects (sugar)

Top-level `redirect` is a list of `{ to, from }` rules. Each desugars to a
redirect-only vhost. Use it for clean host -> address redirects with no backend.

```yaml
redirect:
  - to: https://new.example.com     # bare target -> https:// is assumed
    from:                            # string or list
      - old.example.com             # bare host -> redirects from http AND https
      - http2s://www.example.com    # same as bare (both schemes)
      - https://secure-only.com     # explicit scheme -> that scheme only
```

- A bare `from` host (or `http2s://`) redirects from **both** http and https.
- An explicit `http://` / `https://` `from` redirects from that scheme only.
- Several `from` entries in one rule all point to the same `to`.
- Path is preserved (`/foo?bar` is carried over to the target).
- For an https source you need a certificate for that host (TLS terminates
  before the redirect).

### Redirect-only vhost (underlying form)

The sugar expands to this; you can also write it directly:

```yaml
vhost:
  - to: https://new.example.com
    config:
      url:
        - http://old.example.com
        - https://old.example.com
```

---

## TCP routes

`tcp` is a list of TCP routes on the `https` entrypoint, matched by the TLS SNI
(`HostSNI`). Traefik does not parse HTTP on them: the bytes after the TLS
handshake are copied to the upstream as they are.

```yaml
tcp:
  - sni: endpoint.drop.socha.it          # TLS terminated here, plain TCP to the upstream
    upstream: 100.65.1.50:80
    tls: http
  - sni: [ a.example.com, b.example.com ] # HostSNI(`a.example.com`) || HostSNI(`b.example.com`)
    upstream:
      - 10.0.0.1:80
      - { address: 10.0.0.2:80, weight: 3 }
  - sni: git.example.com                 # TLS goes to the upstream untouched
    upstream: 100.65.0.60:443
    passthrough: true
```

| key           | default | meaning |
|---------------|---------|---------|
| `sni`         | -       | A host name or a list of host names. Plain names only: no scheme, path, port or wildcard. |
| `upstream`    | -       | `host:port`, or a list of `host:port` / `{ address: host:port, weight: N }`. IPv6 hosts go in brackets (`[::1]:80`). With any `weight` set, the servers are balanced by weight (missing weight = 1). |
| `tls`         | `http` if the http resolver exists, else `none` | Cert resolver for the terminated TLS, as for vhosts. `none` uses the static certificates (`tls.certificates`). |
| `passthrough` | `false` | `true` passes the TLS connection to the upstream untouched; the upstream holds the certificate. Mutually exclusive with `tls`. |
| `alpn`        | -       | A protocol or a list of protocols Traefik offers in the TLS handshake (ALPN), e.g. `http/1.1`, `h2`. Terminated TLS only: an error with `passthrough`. See [ALPN](#alpn). |
| `allow`       | -       | As for vhosts (see [allow](#allow-ip-allowlist)): a set name or a list of set names and addresses. A source outside the list has its connection closed. |

- Terminated routes get a certificate for their names (first name `main`, the
  rest `sans`) and the names go to `tls-domains`, like vhost names.
  Passthrough names do not.
- A name may appear in one tcp entry only and must not be served over https
  by a vhost or the dashboard: on the same entrypoint the TCP router would
  take the connection.
- Each entry renders to `runtime/tcp-<first sni>.yaml`; the file is removed
  when the entry goes away.

### ALPN

```yaml
tcp:
  - sni: legacy.example.com
    upstream: 100.65.0.70:80
    tls: http
    alpn: [ http/1.1 ]
```

Without `alpn` a terminated route uses the `default` TLS options, which
offer `h2`, `http/1.1` and `acme-tls/1`. A browser picks `h2`, and since a
TCP route only copies bytes, the upstream receives HTTP/2 frames. Set
`alpn: [ http/1.1 ]` when the upstream speaks only HTTP/1.1 and cannot do
h2c; the client then falls back to HTTP/1.1.

- The entry gets its own TLS options `tcp-<id>` (same id as its router),
  rendered into its `tcp-<first sni>.yaml`: a copy of the role's `default`
  options (same `minVersion`, `cipherSuites`, ...) plus `alpnProtocols`.
  The router references it with `tls.options`.
- Usual values: `http/1.1`, `h2`. Any non-empty protocol id without spaces
  is accepted, in the given order (server preference).
- `acme-tls/1` does not need to be listed: Traefik answers TLS-ALPN-01
  challenges before router matching, and this role uses HTTP-01 anyway.
- lukd plain listeners accept h2c (HTTP/2 with prior knowledge), so routes
  to them need no `alpn`.

### Why a TCP route

- **No HTTP timeouts.** On an http router the `https` entrypoint applies
  `respondingTimeouts.readTimeout` to the whole request, so a long upload is
  cut when the timeout expires. On a TCP route Traefik clears the connection
  deadline right after reading the ClientHello and only copies bytes, so a
  long upload runs until it is done. Timeouts are the upstream's business.
- **End-to-end TLS** (`passthrough`) when the upstream must hold its own
  certificate or see the client's TLS (e.g. client certificates).

What is lost compared to a vhost:

- **The client IP is not visible to the upstream.** It sees Traefik's
  address; there is no `X-Forwarded-For` (Traefik does not touch the HTTP
  stream). The PROXY protocol would carry it, but it is not supported here
  yet.
- No http->https redirect, middlewares, `Host` rewriting or health checks.
  A plain `http://` request for the name still needs a vhost (or the
  entrypoint redirect) on `http`.

---

## Dashboard

```yaml
dashboard:
  url: https://dashboard.example.com
  via: vpns          # optional: force a specific entrypoint
  tls: dns           # cert resolver name, or none
```

- Without `via`, the entrypoint is derived from the `url` scheme
  (`http` / `https` / `http2s`).
- With `via` (alias of `entrypoint`), the dashboard is forced onto that
  entrypoint; its `type` decides the router shape (https -> TLS). The name must
  be a defined entrypoint.
- Basic-auth users come from `confidential.ingress.dashboard.users`.

---

## TLS

### Static certificates

```yaml
tls:
  store: /etc/site/tls/blog
  certificates:
    - /etc/site/tls/blog/vpn.example.com.pem   # absolute path, any extension
    - blogs.vpn.example.com                      # relative -> <store>/blogs.vpn.example.com.pem
    - cert: foo                                  # dict form (relative resolved too)
      key:  foo-key
```

- A string entry uses the same file for cert and key (combined PEM).
- A dict entry takes `cert` (required) and `key` (defaults to `cert`).
- An **absolute** path (`/...`) is used verbatim, with any extension.
- A **relative** path is resolved to `<tls.store>/<value>.pem` (the `.pem`
  suffix is enforced). A relative path without `tls.store` is an error.
- Traefik matches a static certificate to a request by SNI, so a vhost served
  with `tls: none` still gets the static cert when the host matches.
- `tls.certificates` **requires** `provider.file` (validated).

TLS options (`tls.options.default`) are fixed to the Mozilla intermediate
profile (TLS 1.2+, modern cipher suite).

### ACME

```yaml
acme:
  http: true                 # HTTP-01 challenge resolver, named "http"
  dns:
    - provider: digitalocean # DNS-01 challenge
      name: dns              # resolver name (defaults to provider)
      check: true
      delay: 5
  key: RSA2048               # key type
  staging: false             # use Let's Encrypt staging
  resolvers:                 # custom DNS resolvers for the propagation check
    - 1.1.1.1:53
```

DNS provider credentials come from `confidential.ingress.dns` (written to an env
file for Traefik).

---

## Other keys

| key             | default                | meaning |
|-----------------|------------------------|---------|
| `log`           | `error`                | Traefik log level. |
| `access.log`    | `false`                | `true` writes the access log to `/var/log/ingress/traefik/access.json` (`access.log` for the `common` format) (directory from the `traefik-ingress` package, 3.8.3-2 or later; rotation from the role). Kept headers: `User-Agent`, `Referer`, `Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `X-Forwarded-For`, `X-Real-Ip`, `Content-Type`, `Accept`; `Authorization` and `Cookie` are logged as redacted (presence only). |
| `access.format` | `json`                 | Access log format: `json` or `common`. |
| `access.rotate` | `14`                   | Number of daily rotated access logs kept (`/etc/logrotate.d/ingress-traefik`). |
| `runtime.path`  | `ingress_default_runtime_dir` | Directory for the rendered config. |
| `runtime.forwarded` | -                  | `forwardedHeaders` on every entrypoint: `{ insecure: true }` or `{ trust: [ cidr, ... ] }`. |
| `runtime.keep`  | `[]`                   | Extra runtime files to keep during cleanup. |

---

## Files

| file | purpose |
|------|---------|
| `tasks/main.yaml`, `tasks/execute.yaml` | install + render + cleanup |
| `filter_plugins/ingress.py` | `process_ingress_config` - normalises and expands the policy |
| `templates/traefik/main` | static config (`config.yaml`): entrypoints, providers, ACME |
| `templates/traefik/runtime` | shared dynamic config: middlewares, TLS options, static certificates |
| `templates/traefik/vhost` | per-vhost routers/services |
| `templates/traefik/tcp` | per-tcp-entry routers/services |
| `templates/traefik/redirect` | redirect (move) chains |
| `templates/traefik/tls-domains` | list of domains needing certificates |
