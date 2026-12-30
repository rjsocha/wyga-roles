# wyga/vpn/nebula/client

Joins a host to a Nebula network run by someone else, as a user of that
network - not as one of its hosts. The certificate is issued upstream (for
example `vpn-user sign` in the policy repository of that network) and only
delivered here; this role never signs anything and keeps no IP pool. The
address and groups come from the certificate.

The network is described in the policy, under `setup.vpn.client.nebula`.
`setup.vpn` is then a map; its `server.nebula` list is what
`wyga/nebula-vpn` sets up (the old form, `setup.vpn` as a list, still means
`server.nebula`).

```yaml
setup:
  vpn:
    server:
      nebula:
        - name: wyga
          ip: 192.0.2.10/24
    client:
      nebula:
        - name: office                 # /etc/site/vpn/<name>, nebula-vpn@<name>
          tun: office0                 # unique on the host
          offloads: false              # optional: udp_offloads + use_offloads, default true
          port: 4243                   # optional: fixed UDP listen port, default random
          ca: |                        # CA certificate(s) of the network
            -----BEGIN NEBULA CERTIFICATE V2-----
            ...
          crt: |                       # host certificate issued upstream
            -----BEGIN NEBULA CERTIFICATE V2-----
            ...
          key: vpn.office.nebula.key   # path of the private key in confidential
          lighthouse:                  # nebula address: [ public host:port ]
            198.51.100.10: [ "lh.example.net:4242" ]
          relay: [ 198.51.100.10 ]     # optional, default: the lighthouses
          route:                       # optional unsafe routes
            - { to: 192.0.2.0/24, via: 198.51.100.150 }
network:
  interface:
    - use: dns/office0/example         # DNS of the site: wyga/systemd-network, routed as ~example
      dns: [ 198.51.100.10 ]
```

For every site:

- the certificate is public and sits in the policy (`crt`); only the private
  key is secret, read from `confidential` at the dotted path given in `key`,
- the role writes `/etc/site/vpn/<name>/{config.yaml,host.crt,host.key}` and
  runs `nebula-vpn@<name>.service` (from the `nebula-vpn` package), restarted
  when the identity or the configuration changes,
- the role does not touch systemd-networkd: DNS of a site is an interface of
  `network.interface` (`use: dns/<tun>/<domain>`), handled by
  `wyga/systemd-network`; a `dns` key in the site fails the policy.

Inbound traffic from the network is limited to ICMP; outbound is open.
