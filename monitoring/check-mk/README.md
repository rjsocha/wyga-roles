# wyga/monitoring/check-mk

Checkmk monitoring declared under `monitoring.check-mk`, run by
`wyga/monitoring/dispatch` when the host policy sets `monitoring.migrate: true`.
The successor of `wyga/monitoring/legacy` (`setup.monitoring`).

## Policy

Profiles are a catalogue kept in `policy/default.yaml`; a host only selects
them. A profile defines what it brings, it enables nothing by itself.

```yaml
# policy/default.yaml
monitoring:
  check-mk:
    engine: check-mk-agent-push     # default, the only engine so far
    host: [ agent.monitor.example.com ]
    profile:
      common:
        checks: [ apt, audit, needrestart ]
        plugins: [ ssh-policy, logwatch ]
      bird:
        install: [ check-mk-agent-push-bird ]
        checks: [ bird ]
    with: [ common ]                # profiles enabled by default

# policy/<host>.yaml
monitoring:
  check-mk:
    extend: [ bird ]                # added to with
```

- `with` - the list of profiles; a host that sets it replaces the default.
- `extend` - profiles added to `with`; set it in the host policy only
  (`default.yaml` merges with the host policy and lists are replaced, so an
  `extend` in the defaults is lost as soon as a host sets its own).
- The host gets the union of `checks`, `plugins` and `install` of all
  enabled profiles.
- `host` - push endpoints; `auth` and `token` of each come from
  `confidential.monitoring.<endpoint>` (or `secret.monitoring`), with
  `per_host: true` for per-host tokens, as in the legacy role.

## Engine check-mk-agent-push

Installs `check-mk-agent-push` plus every `install` package, writes
`/etc/check_mk/check-mk-agent-push` and links the selected checks and plugins
from `depot.d` into `local/` and `plugins/`; anything else there is removed.
A selected check or plugin missing from the depot after the install stops
the run.

A host moved 1:1 from `setup.monitoring` to `monitoring.check-mk` (same
endpoints, the same checks and plugins, the package of `setup.monitoring.package`
in an `install` list) ends with the same files.

