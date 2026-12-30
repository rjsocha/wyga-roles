# wyga/dnsmasq

DNS forwarder and DHCP server for a LAN, declared under `setup.router.dnsmasq`.
The role installs `dnsmasq`, writes `/etc/dnsmasq.d/host-policy.conf`
and `/etc/default/dnsmasq`, and removes any other file from `/etc/dnsmasq.d`
(the package `README` stays).

`hosts` goes to `/etc/dnsmasq.hosts.d/host-policy` (`hostsdir`) and
`dhcp.host` to `/etc/dnsmasq.dhcp.d/host-policy` (`dhcp-hostsdir`). dnsmasq
watches both directories with inotify, so a change there needs no restart:
hosts are re-read and dropped on their own, removed DHCP reservations need
the SIGHUP the role sends (`systemctl reload dnsmasq`). Only a change of
`host-policy.conf` restarts dnsmasq. Other files in both directories are
removed.

Always set: `bind-dynamic` (DNS only on the `listen` addresses, so another
dnsmasq, for example one started by libvirt, can run on the same host),
`no-resolv`, `no-poll`, `domain-needed`, `bogus-priv`, `no-hosts` (the
`/etc/hosts` of the host is not served - it maps the hostname to 127.0.1.1;
names come from `hosts` only), and `no-ping`
when DHCP is on. `lo` is excluded and dnsmasq is not registered with
resolvconf, so the resolver of the host itself is left alone.

The configuration is checked with `dnsmasq --test` before it is written.

`skip_packages` (any value, the same variable `host-policy` uses) skips
the installation of `dnsmasq-base` and `dnsmasq`, for runs of this role
alone on a host that already has them.

## Policy

```yaml
setup:
  router:
    dnsmasq:
      listen: [ 192.0.2.2 ]             # listen-address
      domain: example.net               # domain= + expand-hosts
      cache:
        negative: true                  # cache negative answers, default false (no-negcache)
        ttl:
          max: 3600                     # max-cache-ttl in seconds, default: not set
      server: [ 192.0.2.53 ]            # upstream resolvers
      forward:                          # server=/zone/address, one server or a list
        vm: 10.53.53.53
        198.51.100.0/22: [ 10.53.53.53, 10.53.53.54 ]   # network: its reverse zones
      hosts:                            # hostsdir file
        - { ip: 192.0.2.11, name: [ gw.example.net, gw ] }
        - { ip: 192.0.2.12, name: nas.example.net }
      record:                           # host-record=name,ip[,ttl]
        - { name: registry.dns.vm, ip: 10.53.53.53, ttl: 3600 }
      ptr:                              # ptr-record, reverse name only, no A record
        - { ip: 198.51.100.1, name: gw.example.net }
      include: [ site/example/dnsmasq/lan.yaml ]
      dhcp:
        range: [ 192.0.2.100, 192.0.2.199 ]
        lease: 1h                       # default 1h
        authoritative: true             # dhcp-authoritative, default false
        rapid: true                     # dhcp-rapid-commit, default false
        router: 192.0.2.1
        dns: [ 192.0.2.2, 192.0.2.3 ]
        search: [ vm, example.net ]
        host:                           # dhcp-hostsdir file: mac,ip[,name]
          - { mac: "52:54:00:12:34:56", ip: 192.0.2.10, name: ws }
        tag:                            # dhcp-mac=set:<name>,<mac>, options per tag
          - { name: libvirt, mac: "52:54:00:*:*:*", router: 192.0.2.254 }
```

`dhcp.tag` marks clients by MAC (wildcards allowed) and gives them their own
`router`; a tagged option wins over the untagged `dhcp.router`.

`include` lists files in the policy repository (path relative to it, only
`site/<site>/dnsmasq/<name>.yaml`) holding `hosts`, `record` and `ptr` lists, `dhcp.host` and the `forward`
map, nothing else. A `forward` zone may name one server or a list. Their entries come first, the entries from the policy are appended.
`dhcp.host` from the files is used only when the policy defines `dhcp`. One file shared by several routers keeps the local names in one
place:

```yaml
---
record:
  - { name: registry.dns.vm, ip: 10.53.53.53, ttl: 3600 }
hosts:
  - { ip: 192.0.2.11, name: gw.example.net }
ptr:
  - { ip: 198.51.100.1, name: gw.example.net }
dhcp:
  host:
    - { mac: "52:54:00:12:34:56", ip: 192.0.2.10 }
```

A `forward` key with a prefix (CIDR, no host bits) stands for the reverse
zones of that network: `in-addr.arpa` per octet down to /24, `ip6.arpa` per
nibble down to /64. `198.51.100.0/22` becomes `100.51.198.in-addr.arpa` ...
`103.51.198.in-addr.arpa`, `10.1.2.128/25` the zone of its /24,
`2.1.10.in-addr.arpa`. Every zone gets its own `server=` line per server
(dnsmasq truncates long configuration lines).

`ptr` gives a second address of a host (VPN, uplink) its name in reverse
lookups (traceroute, `ping -R`) without adding it to the forward answer of
that name. `record` and `ptr` live in `host-policy.conf`, so changing them
restarts dnsmasq.

Two servers on one LAN: give them disjoint ranges and set `authoritative`
and `rapid` on one of them only. That one answers a DISCOVER with an ACK at
once and wins; the other one offers only when the first is silent. Two
authoritative servers NAK each other's requests ("wrong server-ID").

The DHCP subnet is taken from the address of the interface the request
arrives on, so `range` must lie inside a subnet configured on that
interface.
