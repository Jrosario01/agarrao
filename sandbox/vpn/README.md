# VPN gateway firewall rules for the throwaway browser

`post-rules.txt` is loaded by Gluetun at startup. It applies only to the browser's user (uid 1001,
`pwuser`) and drops traffic to this machine (except the gateway's DNS on port 53), private and
local-network ranges, link-local and cloud-metadata addresses, and multicast.

Why the `mangle` table and DROP (not REJECT): Gluetun re-reads its own `filter` table rules when
the VPN reconnects and can't parse owner matches or custom chains there ("unknown target"),
which made it skip cleaning up old rules. It never reads `mangle`, and REJECT isn't allowed in
`mangle`, so blocked connections time out instead of being refused. Same protection.

No comments in `post-rules.txt` itself: every line is run as a command.
Test live with `uv run sandbox check`.
