# wyga/keepalived

VRRP failover addresses (for example the default gateway of a LAN shared by
routers), declared under `setup.router.keepalived`. The role installs
`keepalived`, writes `/etc/keepalived/keepalived.conf` (checked with
`keepalived --config-test` first) and reloads the service on a change.

Always set: `vrrp_version 3`, multicast advertisements (no unicast peers, so
all routers must share the segment of `interface`) and `state BACKUP` on
every router - the one with the highest `priority` becomes master. VRRPv3
has no authentication, so none is configured.

## Policy

```yaml
setup:
  router:
    keepalived:
      instance:
        - name: GATEWAY
          interface: enp2s0
          id: 10                      # virtual_router_id, 1-255, unique on the segment
          priority: 100               # 1-254, highest wins
          advert: 1                   # advert_int in seconds, default 1
          address: [ 192.0.2.254/24 ]
          excluded: [ "fd00::254/64" ]  # virtual_ipaddress_excluded (optional)
          master:
            interface: [ enp1s0 ]     # up only while MASTER (optional)
```

`master.interface`: interfaces brought up (`networkctl up`) when the
instance becomes MASTER and down on BACKUP, FAULT or STOP, through
`/etc/site/keepalived/notify-<name>` (root only, `enable_script_security`).
For a backup uplink - only the master holds the link. Give the interface
`activation: manual` in `wyga/systemd-network`, so it stays down after
boot until keepalived decides.

`excluded`: addresses moved with the master but not carried in VRRP adverts,
so one instance can hold both families (VRRPv3 adverts carry a single one).

VRRP (IP protocol 112) must be accepted on `interface`; the `router`
firewall profile accepts everything from its `lan` interfaces.
