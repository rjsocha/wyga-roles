# wyga/workstation

Desktop workstation setup, declared under `setup.workstation`.

## Wakeup

```yaml
setup:
  workstation:
    wakeup:
      disable:
        - usb: 046d:c548        # USB vendor:product id
```

`wakeup.disable`: devices that must not wake the host from sleep. Each entry
becomes a rule in `/etc/udev/rules.d/90-wyga-wakeup.rules` that sets
`power/wakeup` to `disabled` when the device appears, so it holds after a
reboot and after replugging, on any port. A changed file is applied at once
(`udevadm control --reload`, `udevadm trigger --action=add
--subsystem-match=usb`). Without the key the file is removed.

Find the id with `lsusb` or `cat /sys/bus/usb/devices/<port>/idVendor
idProduct`, and the device that woke the host by comparing
`/sys/class/wakeup/*/event_count` before and after the wakeup.
