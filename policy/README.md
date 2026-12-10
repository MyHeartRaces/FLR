# Routing policy

FLR 1.0 ships separate stock profiles. Local destinations stay local in both.

- **Tunnel** sends unlisted traffic to the ISP. It routes selected service
  domains and documented restricted services through the VPN, including
  Discord, Telegram, Instagram, X, YouTube, Apple, ChatGPT, and Path of Exile
  and World of Warcraft web, account, patch, and community tools.
- **Full proxy** sends unlisted traffic through the VPN. A narrow set of
  Russian government, postal, bank, and payment service domains uses the ISP.

These are reviewed snapshots. Domain rules use FLR DNS, and the stock lists
avoid blanket routing for shared CDNs and Russian IPv4 networks. Essential
Apple push and native Telegram IPv4 ranges are also included. The neutral
image policy remains available for fail-closed recovery.

## Sources

The stock profiles use the routing roles described by the RoscomVPN Happ
[Default](https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/a6118d282c30ac1b9fcc03b04f51d1b951701341/HAPP/DEFAULT.JSON)
and [Whitelist](https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/a6118d282c30ac1b9fcc03b04f51d1b951701341/HAPP/WHITELIST.JSON)
profiles. Those full profiles remain available through the importer.

- [Re:filter snapshot](https://github.com/1andrevich/Re-filter-lists/tree/b58e0732d19807b8341a4aa6c3ac48f1b14b5735)
  provides a reviewed subset of restricted domains. [MIT license](stock/LICENSE.refilter.txt)
- [Telegram IPv4 ranges](https://core.telegram.org/resources/cidr.txt),
  [Apple network requirements](https://support.apple.com/en-us/101555),
  [Discord voice protocol](https://docs.discord.com/developers/topics/voice-connections),
  and [OpenAI network recommendations](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps)
  inform service coverage.
- [PoE community tools](https://www.poewiki.net/wiki/List_of_Path_of_Exile_community_websites)
  inform the PoE stock lists. Game traffic that bypasses these domain matches
  follows the configured routing profile.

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

The controller reports a rejected or unexpectedly missing overlay and uses the
neutral recovery policy. Tunnel defaults to the VPN when the expected policy
or custom rules file is missing or rejected. A completed reset records the
intentional use of the chosen stock profile. The two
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
