# Routing policy

The image ships a neutral policy. Local destinations (LAN, private ranges
and `.lan`/`.local` names) stay local. Unlisted public traffic uses the VPN
in **Full proxy** and the ISP in **Tunnel**. Owner rules live on the router.

## Private overlay

Both profiles accept the same overlay layout. Full proxy uses
`/etc/flr-runtime/policy/`. Tunnel uses `/etc/flr-runtime/routing-tunnel/policy/`.

```
policy.json                 {"format":"flint2-home-vpn-routing-policy","version":3,"default_class":"vpn-general"}
rulesets/local-domains.json
rulesets/local-ips.json
rulesets/vpn-required.json         domains/CIDRs that must use the VPN (wins over direct lists)
rulesets/direct-essential.json     services that must go direct (banks, government)
rulesets/game-platforms.json       game platforms, carried by the Games class
rulesets/vpn-services.json         services pinned to the VPN
rulesets/roscom-direct-domains.json  broad direct domains
rulesets/roscom-direct-ips.json      broad direct CIDRs
```

Each ruleset is `{"version":3,"rules":[{"domain":[…],"domain_suffix":[…],
"domain_keyword":[…],"domain_regex":[…],"ip_cidr":[…]}]}`.

The controller reports a rejected overlay and uses the image policy for that
profile. Tunnel defaults to the VPN if it loses an expected overlay or if its
custom rules file is missing or rejected. A completed reset records the
intentional use of the image policy and restores the ISP default. The two
profiles, their backups, and that selection are kept across sysupgrade.
After a restore is interrupted, startup recovers the parked overlay and keeps
the VPN fallback until an administrator restores, resets, or imports a policy.
On the first FLR 0.9 startup, Tunnel starts with a copy of the local, VPN and
game lists that applied in FLR 0.8 Tunnel. Inherited direct lists start empty.

## Managing it from LuCI

Under **FLR → Routing**, select Full proxy or Tunnel to browse rulesets,
edit custom rules, and import or export that profile. Both profiles accept VPN
and Direct rules for domains, IPv4 addresses, subnets and ranges. A direct
exception can carve out a destination inside a Tunnel VPN rule. Local
destinations have priority. On first startup, enabled and disabled legacy
custom VPN rules are copied into Tunnel. Each profile saves its own edits,
exports and previous overlay. Changes to the active profile apply to new
connections without restarting the VPN. [API and file formats](../docs/ROUTER-API.md#routing-policy-api)

## RoscomVPN profiles

The same page can build the overlay from a RoscomVPN routing profile (Happ or
INCY JSON, an edited copy, or its routing link): presets for the published
Whitelist and Default profiles, an HTTPS URL or a file. The router downloads
the geosite and geoip files the profile names (through the VPN while it
runs), converts DirectSites/DirectIp into the broad direct lists,
ProxySites/ProxyIp into VPN lists and private categories into local
destinations, and installs the result like an import: the previous overlay
becomes the backup, custom rules stay. Preview shows the conversion report
without changing anything. It never runs on its own. Mapping, skipped
entries, download path and limits: `docs/ROUTER-API.md`, "RoscomVPN import".
