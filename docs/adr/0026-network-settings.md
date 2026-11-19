# ADR-0026: The owner's network settings (DHCP or a static address)

**Status:** accepted and built.

## Context
NOVA's network service (`netdrv`, ADR-0022) took its address, router and name server from DHCP, and nothing else. Many networks don't offer DHCP, and an owner may want a fixed address: a server, a lab, a machine installed on its own disk (step 6). The owner asked for both: DHCP, and static settings they can enter.

## Decision
- **Two modes.**
  - `dhcp`: the default, and what NOVA uses when nothing is saved.
  - `static <address>/<prefix> <router> <name server>`.
- **Where they live.** On the NOVA store, under the system's own namespace `nova:net` (key `ipv4`), so no app can read or change them. With no store, settings apply until restart.
- **Applied, then kept.** A change goes to the network service first (mailbox op 7). The service parses it as hostile text and refuses anything that isn't a usable configuration:
  - the address must be a host address on its network, not the network or broadcast address;
  - the prefix must be 1–30;
  - the router must be on the same network and not the address itself;
  - none of the addresses may be 0/8, loopback, multicast or reserved.

  Only settings the service accepted are saved, so a mistake never survives a restart. The kernel also checks the shape (four dotted numbers, `/prefix`, at most 128 characters) before sending anything.
- **Applied again** when the service starts (at boot) and each time it restarts after a crash.
- **Who can change them.** The owner, in NOVA's Terminal (`network`, `network dhcp`, `network static …`), or an agent with the `control` capability (`net-set`, audited). `net` (observe) shows:
  - the mode;
  - the address and prefix;
  - the router and name server;
  - what is saved.

  The Terminal's change runs after the desktop is unlocked, because it reaches the driver and the store.
- **Kernel/service boundary.** The kernel still parses no packets. The service reports the mode and prefix in the mailbox (offsets 120 and 124).

## Tested (`_netconfig` in `tools/nova.py`)
- DHCP by default.
- A static address works: a host server is fetched through it.
- Eight malformed or impossible settings are refused and change nothing:
  - a router outside the network;
  - the network address;
  - prefix 33;
  - an octet over 255;
  - a missing field;
  - loopback;
  - trailing junk;
  - 200 characters.
- **Negative control:** a static address on the wrong network is applied as given, and then nothing is reachable. This shows the settings are really what the service uses.
- The settings survive a restart and are applied at boot.
- The Terminal shows them and switches back to DHCP.

## Not yet
- IPv4 only; one card; one name server.
- No settings panel with fields: the owner types the settings in NOVA's Terminal.
- No per-network profiles (Wi-Fi isn't there yet).
