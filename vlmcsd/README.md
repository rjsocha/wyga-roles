# wyga/vlmcsd

KMS emulator (`vlmcsd`) declared under `setup.router.vlmcsd`. The role
installs `wyga-vlmcsd` (skipped with `skip_packages`), writes
`/etc/default/vlmcsd` and keeps the `vlmcsd` service enabled and running.
A change of the file restarts it.

## Policy

```yaml
setup:
  router:
    vlmcsd:
      listen: [ 192.0.2.254 ]           # -L address:port, one per address
      port: 1688                        # default 1688
```

On routers sharing a VRRP address, listen on that address on every router:
with `net.ipv4.ip_nonlocal_bind = 1` the service starts on the BACKUP too,
and the router holding the address answers.
