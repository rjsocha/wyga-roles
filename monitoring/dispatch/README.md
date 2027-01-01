# wyga/monitoring/dispatch

Entry point for monitoring. Runs the monitoring roles the policy asks for.

- Without `monitoring.migrate`: `setup.monitoring` runs
  `wyga/monitoring/legacy` (the former `wyga/monitoring`, unchanged); a
  `monitoring.check-mk` block (for example the catalogue in `default.yaml`)
  is ignored.
- With `monitoring.migrate: true` in the host policy:
  `wyga/monitoring/check-mk` runs and `setup.monitoring` is ignored, also when
  it comes from `default.yaml`.

```yaml
# policy/<host>.yaml
monitoring:
  migrate: true
```

`migrate` is temporary: it lives as long as the legacy role. When the last
host is moved, legacy and `setup.monitoring` go away and the switch is no
longer read.

Other subsystems added under `monitoring.*` will run next to `check-mk`.
