---
title: TCP uptime from timestamps
description: Estimate how long a client or a server has been running from its TCP timestamps, and when that estimate cannot be trusted on current systems.
---

**Huginn Net** provides an estimate of how long the system has been running since its last boot for TCP traffic. Uptime is calculated separately for both client and server endpoints based on TCP timestamp analysis.

:::caution
**Important:** Uptime estimation has **limited accuracy on modern systems**. Most modern operating systems (Windows 10+, Linux 4.10+, macOS 10.12+) randomize TCP timestamps for privacy/security, making uptime estimation unreliable or impossible. This feature works best on legacy systems, embedded devices, IoT hardware, and some server distributions.
:::

## Client Uptime

Estimates uptime for the client (connection initiator) based on TCP timestamps from outgoing packets.

```bash
[TCP Uptime - Client] 1.2.3.4:1524 → 4.3.2.1:80
  Uptime: 0 days, 11 hrs, 16 min (modulo 198 days)
  Freq:   250.00 Hz
```

## Server Uptime

Estimates uptime for the server (connection responder) based on TCP timestamps from response packets.

```bash
[TCP Uptime - Server] 4.3.2.1:80 → 1.2.3.4:1524
  Uptime: 12 days, 5 hrs, 32 min (modulo 497 days)
  Freq:   100.00 Hz
```

## Uptime Key Fields

- **Uptime**: Estimated time since boot, in days, hours, and minutes. `modulo` is how many days the timestamp counter takes to start again. 250 Hz wraps near 198 days. 100 Hz wraps near 497 days.
- **Freq**: The clock of the timestamps, in Hz, as it was measured: for example `942.86`. The uptime is calculated with it rounded, here to 1000.

It is reported once for each side of a connection, when two of its timestamps are far enough apart (25 ms or more).

## Known Limitations

- **Modern OS Randomization:** Windows 10+, Linux 4.10+, and macOS 10.12+ randomize TCP timestamps for privacy, rendering uptime estimation unreliable.
- **Counter Wraparound:** TCP timestamp counters eventually wrap around, leading to ambiguity in absolute uptime values.
- **Best Effort:** Uptime estimation is a best-effort technique and should not be relied upon for critical security decisions on modern systems.
- **Works Best On:** Legacy systems, embedded devices, IoT hardware, and some server distributions that haven't implemented timestamp randomization.
