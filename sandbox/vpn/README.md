# VPN gateway firewall rules: the door of the browser's private room

The throwaway browser never shares the gateway's network. Each job gets its own private room
on the Docker network `scamcheck-browsernet` (10.250.77.0/24): internal (no way out) and
isolated (no address on this computer). The room's only route is to the gateway at
10.250.77.2. `post-rules.txt`, loaded by Gluetun at startup, decides what passes that door:

- to the gateway itself: only DNS (port 53), answered by Gluetun's DNS, which refuses names
  that point to private addresses. Its control (8000) and health (9999) services: dropped.
- forwarded: only out through the tunnel (`tun0`), translated to the tunnel's address.
  Anything else (the gateway's normal network, i.e. this computer and the home network) is
  dropped, and so is anything to private, local-network, link-local, cloud-metadata or
  multicast ranges, even through the tunnel (Proton's internal addresses).
- with the tunnel down there is no route through `tun0`, so nothing passes.

Rules match the room's addresses, not users, so they hold with gVisor (whose connections
come from root, like Gluetun's own).

Why the drops are in the `mangle` table: Gluetun re-reads its own `filter` rules when the VPN
reconnects and can't parse rules it didn't write in some forms, then skips cleaning up. The
few `filter` rules here (the forwarding ACCEPTs and DNS) are plain ones it can read.

No comments in `post-rules.txt` itself: every line is run as a command.
Test live with `uv run sandbox check`.
