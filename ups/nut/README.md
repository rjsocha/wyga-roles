# wyga/ups/nut

Network UPS Tools declared under `setup.ups.nut`. The role installs
`nut-server` and `nut-client` (only `nut-client` in `netclient` mode; skipped
with `skip_packages`), writes the files in `/etc/nut/` and keeps the drivers
(`nut-driver@<ups>`), `nut-server` (upsd) and `nut-monitor` (upsmon) enabled
and running. A change of `ups.conf` regenerates the driver units and restarts
the drivers and upsd; `upsd.conf` and `upsd.users` restart upsd; `upsmon.conf`
restarts upsmon.

## Policy

```yaml
setup:
  ups:
    nut:
      mode: standalone              # standalone | netserver | netclient
      ups:                          # standalone, netserver: UPS on this host
        - name: ever                # [a-z0-9_-], nut-driver@<name>
          driver: usbhid-ups        # default usbhid-ups
          port: auto                # default auto
          vendor: "2e51"            # optional, quoted 4-digit hex
          product: "0000"           # optional, quoted 4-digit hex
          serial: "..."             # optional, two UPS with the same IDs
          desc: EVER ECO PRO AVR CDS
          shutdown:                 # optional, shut down at whichever comes first
            charge: 50              # % of battery.charge
            runtime: 300            # seconds of battery.runtime
          override:                 # optional, override.<key> in ups.conf
            battery.charge.low: 40
            battery.runtime.low: 300
      listen: [ 127.0.0.1 ]         # upsd LISTEN, port 3493, default 127.0.0.1
      user:                         # upsd.users, not on netclient
        - { name: local, role: primary }     # upsmon on this host
        - { name: remote, role: secondary }  # upsmon on the clients
        - { name: admin, role: admin }       # upscmd, upsrw, FSD
      monitor:                      # upsmon.conf MONITOR
        - { ups: ever@localhost, power: 1, user: local, role: primary }
      shutdown: /sbin/shutdown -h +0   # default
```

Passwords come from `confidential.nut.password.<user>`, for `user` and for
`monitor` alike. On a `netclient` the monitor user is the one defined on the
server. List them in the policy so a missing one stops the run before any
change:

```yaml
- hostname: ...
  confidential:
    - nut.password.local
```

- `standalone`: UPS, upsd and upsmon on one host; upsd on localhost.
- `netserver`: the same, with upsd also on a LAN address and a `secondary`
  user for each client. Port 3493/tcp has to be open in the firewall policy.
- `netclient`: upsmon only, `MONITOR <ups>@<server>`, role `secondary`.

User roles: `primary` and `secondary` are upsmon users (`upsmon primary`,
`upsmon secondary`); `admin` gets `actions = SET FSD` and `instcmds = ALL`
(instant commands, writable variables, FSD) and no upsmon line.

`shutdown` makes the driver decide low battery itself (`ignorelb`, with
`override.battery.charge.low` and `override.battery.runtime.low`; the one
not given is 0, so it never triggers) instead of the flag reported by the
UPS. upsmon writes `/etc/site/ups/shutdown` (`POWERDOWNFLAG`) before the shutdown, and
at its very end the `nutshutdown` hook of the package tells the UPS to cut the
output (`shutdown.return`, after `ups.delay.shutdown` seconds) and to power it
back when the mains returns.

upsmon shuts the host down when a UPS it takes power from (`power` above 0)
is on battery with low battery (`OB LB`), or is lost while last seen on
battery. A `primary` sets FSD first and waits for the `secondary` hosts.

Reading the UPS:

```sh
upsc -l
upsc ever@localhost
upscmd -l ever@localhost
```
