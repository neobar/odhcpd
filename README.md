# odhcpd - Embedded DHCP/DHCPv6/RA Server & Relay

## Abstract

odhcpd is a daemon for serving and relaying IP management protocols to
configure clients and downstream routers. It tries to follow the RFC 6204
requirements for IPv6 home routers.

odhcpd provides server services for DHCP, RA, stateless and stateful DHCPv6,
prefix delegation and can be used to relay RA, DHCPv6 and NDP between routed
(non-bridged) interfaces in case no delegated prefixes are available.


## Features

1. Router Discovery support (solicitations and advertisements) with 2 modes:
   * server: RD server for slave interfaces
     * automatic detection of prefixes, delegated prefix and default routes, MTU
     * automatic reannouncement when changes to prefixes or routes occur

   * relay: RD relay between master and slave interfaces
     * support for rewriting announced DNS-server addresses in relay mode

2. DHCPv6-support with 2 modes of operation
   * server: stateless, stateful and PD-server mode
     * stateless and stateful address assignment
     * prefix delegation support
     * dynamic reconfiguration in case prefixes change
     * hostname detection and hosts-files creation
     * registration of self-generated (e.g. SLAAC; RFC 9686) addresses

   * relay: mostly standards-compliant DHCPv6-relay
     * support for rewriting announced DNS-server addresses

3. DHCPv4-support
   * server: stateless and stateful mode

4. Proxy for Neighbor Discovery messages (solicitations and advertisements)
   * support for auto-learning routes to the local routing table
   * [NDP relay](#ndp-relay) with probe rate limits, optional client verification,
     automatic gateway discovery and create-only repairs
   * support for marking interfaces "external" not proxying NDP for them
     and only serving NDP for DAD and for traffic to the router itself
     [Warning: you should provide additional firewall rules for security]

5. IPv6 PxE Support


## Compiling

odhcpd uses cmake:
* To prepare a Makefile use: `cmake .`
* To build / install use: `make` / `make install` afterwards.
* To build DEB or RPM packages use: `make package` afterwards.


## Configuration

odhcpd uses a UCI configuration file in `/etc/config/dhcp` for configuration
and may also receive information from ubus


### Section of type odhcpd

| Option	| Type	|Default| Description |
| :------------ | :---- | :----	| :---------- |
| maindhcp	| bool	| 0	| Use odhcpd as the main DHCPv4 service |
| hostsdir	| string|	| DHCPv4/v6 hostfile directory (one file per interface will be created, see also `hostsdir` in sections of type dhcp) |
| leasedir	| string|	| Directory for the DHCPv4/v6 lease files (one file per interface; their contents are internal to odhcpd and may change) |
| loglevel	|integer| 4	| Syslog level priority (0-7) |
| piodir	|string |	| Directory to store IPv6 prefix information (to detect stale prefixes, see RFC9096, §3.5) |


### Sections of type dhcp (configure DHCP / DHCPv6 / RA / NDP service)

| Option		| Type	|Default| Description |
| :-------------------- | :---- | :---- | :---------- |
| interface		|string	|`<name of UCI section>`| logical OpenWrt interface |
| ifname		|string	|`<resolved from logical>`| network device |
| networkid		|string	|same as ifname| compat. alias for ifname |
| master		|bool	| 0	| is a master interface for relaying |
| ra			|string	|disabled| Router Advert service [disabled\|server\|relay\|hybrid] |
| dhcpv6		|string	|disabled| DHCPv6 service [disabled\|server\|relay\|hybrid] |
| dhcpv4		|string	|disabled| DHCPv4 service [disabled\|server] |
| ndp			|string	|disabled| Neighbor Discovery Proxy [disabled\|relay\|hybrid] |
| dynamicdhcp		|bool	| 1	| Dynamically create leases for DHCPv4 and DHCPv6 |
| dhcpv6_assignall	|bool	| 1	| Assign all viable DHCPv6 addresses in statefull mode; if disabled only the DHCPv6 address having the longest preferred lifetime is assigned |
| dhcpv6_hostidlength	|integer| 12	| Host ID length of dynamically created leases, allowed values: 12 - 64 (bits). |
| dhcpv6_na		|bool	| 1	| DHCPv6 stateful addressing hands out IA_NA - Internet Address - Network Address |
| dhcpv6_pd		|bool	| 1	| DHCPv6 stateful addressing hands out IA_PD - Internet Address - Prefix Delegation (PD) |
| dhcpv6_pd_preferred   |bool | 0 | Set the DHCPv6-PD Preferred (P) flag in outgoing ICMPv6 RA message PIOs (RFC9762); requires `dhcpv6` and `dhcpv6_pd`. |
| dhcpv6_pd_min_len	|integer| 62	| Minimum prefix length to delegate with IA_PD (adjusted, if necessary, to be longer than the interface prefix length).  Range [1,64] |
| dhcpv6_relay_servers |list| - | IPv6 addresses of DHCPv6 servers to relay the DHCPv6 Messages to |
| router		|list	|`<local address>`| IPv4 addresses of routers on a given subnet (provided via DHCPv4, should be in order of preference) |
| dns			|list	|`<local address>`| DNS servers to announce, accepts IPv4 and IPv6 |
| dnr			|list	|disabled| Encrypted DNS servers to announce, `<priority> <domain name> [<comma separated IP addresses> <SvcParams (key=value)>...]` |
| dns_service		|bool	| 1	| Announce the address of interface as DNS service if the list of dns is empty |
| domain		|list	|`<local search domain>`| Search domains to announce |
| leasetime		|string	| 12h	| DHCPv4 address leasetime |
| start			|integer| auto	| First pool address, as an offset from the network address. Default: 100 (less on /25 to /28) |
| limit			|integer| auto	| Number of addresses in the pool, cut off at the end of the subnet. Default: 150 (less on /25 to /28 if `start` isn't set) |
| max_preferred_lifetime|string	| 45m	| Upper limit for the preferred lifetime for a prefix |
| max_valid_lifetime	|string	| 90m	| Upper limit for the valid lifetime for a prefix |
| ra_default		|integer| 0	| Override default route - 0: default, 1: ignore no public address, 2: ignore all |
| ra_flags		|list	|other-config| List of RA flags to be advertised in RA messages [managed-config\|other-config\|home-agent\|none] |
| ra_slaac		|bool	| 1	| Advertise that prefixes (which are <= 64 bits long) on this interface can be used for SLAAC (the "A" flag in the PIO, RFC4861, §4.6.2) |
| ra_advrouter		|bool   | 0	| Advertise the IPv6 address of this router in RA messages (the "R" flag in the PIO, RFC6275, §7.2) |
| ra_offlink		|bool	| 0	| Announce prefixes off-link |
| ra_preference		|string	| medium| Route(r) preference [medium\|high\|low] |
| ra_maxinterval	|integer| 600	| Maximum time allowed between sending unsolicited RA |
| ra_mininterval	|integer| 200	| Minimum time allowed between sending unsolicited RA |
| ra_lifetime		|integer| 2700	| Value to be placed in Router Lifetime field of RA (0: not a default router, otherwise `ra_maxinterval`-65535). Not recommended to be more than 2700 (RFC9096); some old hosts might not accept more than 9000 (RFC8319) |
| ra_reachabletime	|integer| 0	| Reachable Time in milliseconds to be advertised in RA messages |
| ra_retranstime	|integer| 0	| Retransmit Time in milliseconds to be advertised in RA messages |
| ra_hoplimit		|integer| 0	| Current hoplimit to be advertised in RA messages |
| ra_mtu		|integer| -	| MTU to be advertised in RA messages |
| ra_dns		|bool	| 1	| Announce DNS configuration in RA messages (RFC8106) |
| ra_pref64		|string	| -	| Announce PREF64 option for NAT64 prefix (RFC8781) [IPv6 prefix] |
| ndproxy_routing	|bool	| 1	| Learn routes from NDP |
| ndproxy_slave		|bool	| 0	| NDProxy external slave |
| ndp_prime |bool| 0 | Observe downstream IPv6 addresses. Requires NDP relay and a master with a global /64. |
| ndp_prime_repair |bool| 0 | Opt into native create-only repair on a verified downstream with route learning enabled. |
| ndp_prime_bootstrap |bool| 1 | Allow a unicast check of the upstream /64’s `::1` candidate when automatic discovery has no cached or learned gateway. |
| ndp_prime_gateway |string| unset | Global IPv6 gateway in the relayed /64 or `auto` for discovery. |
| ndp_prime_nexthop |string| unset | Link-local IPv6 next hop on the relay master or `auto` for discovery. |
| ndp_sndbuf_kib |integer| 1024 | Downstream NDP probe socket SO_SNDBUF request in KiB (0 keeps the OS default, maximum 4096). Linux normally reports twice this value. Ignored on master interfaces. |
| ndp_from_link_local	|bool	| 1	| Use link-local source addresses for NDP operations (RFC 4861, §4.2 compliance) and macOS compatibility |
| prefix_filter		|string	|`::/0`	| Only advertise on-link prefixes within the provided IPv6 prefix; others are filtered out. [IPv6 prefix] |
| ntp			|list	|`<local address>`| NTP servers to announce accepts IPv4 and IPv6 |
| upstream		|list	| -	| A list of interfaces which can be used as a source of configuration information (e.g. for NTP servers, if not set explicitly). |
| captive_portal_uri |string | no  | The API URI to be sent in RFC8910 captive portal options, via DHCPv4, DHCPv6, and ICMPv6 RA. |
| ipv6_only_preferred   |integer| 0 | Indicate that IPv6-only mode is preferred (RFC8925) [V6ONLY_WAIT time in seconds] |
| hostsdir		|string	|`<hostsdir of the odhcpd section>`| Directory for this interface's hostfile (`odhcpd.hosts.<interface>`), e.g. to give it to a separate DNS server instance |



### Sections of type host (static leases)
| Option		| Type	|Default| Description |
| :-------------------- | :---- | :---- | :---------- |
| interface		|list	|(none) | Logical OpenWrt interface(s) this static lease applies to; all interfaces if not set |
| ip			|string	|(none) | IPv4 host address or `ignore` to ignore any DHCPv4 request from this host |
| mac			|list	|(none) | Hexadecimal MAC address(es) |
| duid			|list	|(none) | Hexadecimal DUID(s), or DUID%IAID(s) |
| hostid		|string	|(none)	| IPv6 tokenised IID or `ignore` to ignore any DHCPv6 request from this host |
| name			|string	|(none) | Hostname |
| leasetime		|string	|(none) | DHCPv4/v6 lease time |

A host can have several sections with the same `mac`/`duid`, e.g. one per VLAN with a
different `ip` on each. If you do that, give each of them an `interface` list.


### Sections of type boot6
| Option	| Type	|Required|Description |
| :------------ | :---- | :----	| :---------- |
| url		|string	| yes	| e.g. `tftp://[fd11::1]/pxe.efi` |
| arch		|integer| no	| the arch code. `07` is EFI. If not present, this boot6 will be the default. |

odhcpd also uses the UCI configuration file `/etc/config/network` for configuration
of the following options:

### Section of type globals
| Option            | Type	|Required|Description |
| :----------------	| :---- | :----	| :---------- |
| dhcp_default_duid |string | no	| The DUID to use to identify the DHCPv6 server to clients. |


### System variables for Timezone options (uci system.system)
| Option  | Type  |Required|Description |
| :------------ | :---- | :---- | :---------- |
| timezone   |string | no | e.g. `EST5EDT4,M3.2.0/02:00,M11.1.0/02:00` |
| zonename    |string| no  | e.g. `Europe/Zurich` |


## ubus Interface

odhcpd currently exposes the following methods under the `dhcp` object path:

| Method	| Arguments	| Description |
| :------------ | :------------ | :---------- |
| `ipv4leases`  | `none`	| Lists all currently active DHCPv4 leases per interface |
| `ipv6leases`	| `none`	| Lists all currently active DHCPv6 leases per interface |
| `ipv6ra`	| `none`	| Lists announced IPv6 prefixes per interface |
| `ndp_status` | `none` | Reports relay settings, gateway discovery and client status per interface |
| `ndp_neighbors` | `none` | Lists observed addresses, reachability checks and relay integrity |
| `ndp_stats` | `none` | Reports probe, discovery, audit and repair counters |
| `ndp_relay_events` | `none` | Lists the last 64 relay integrity and repair events per downstream interface |
| `add_lease`	| options as in the cfg `host` section | Creates a new static lease, the arguments need to be formatted as a valid JSON string |
| `remove_active_lease4` | `interface,address[,mac][,reconf]` | Removes an active DHCPv4 lease |
| `remove_active_lease6` | `interface,duid,type[,iaid][,reconf]` | Removes an active DHCPv6 lease or a client's registered addresses |

These can be called by running e.g. `ubus call dhcp ipv6leases` on your OpenWrt
device.

The replies of `ipv4leases`, `ipv6leases` and `ipv6ra` contain an `interface`
table with an entry per logical interface (e.g. `lan`), which has the
interface's `device` (e.g. `br-lan`) and its `leases` (or, for `ipv6ra`,
`prefixes`).

`remove_active_lease4`/`remove_active_lease6` remove one lease as listed by
`ipv4leases`/`ipv6leases`, e.g. a stale lease whose client is gone. The lease
is given by its `interface` and `address` (DHCPv4; `mac` is optional and must
match if given), or by its `interface`, `duid` and `type` (DHCPv6): `na` (an
entry with `ipv6-addr`) or `pd` (with `ipv6-prefix`), both with the entry's
`iaid`, or `self-generated` (the addresses the client has registered).

If the client supports it, it is first asked to renew (FORCERENEW or
Reconfigure) and the lease is removed when it does, or when it doesn't answer;
with `reconf` set to false, the lease is removed at once. The reply says which
happened (`reconfiguring`). Until the lease is removed, it has the
`removing` flag.

odhcpd sends the following notifications to the subscribers of the `dhcp`
object:

| Name		| Parameters			| Description	|
| :------------ | :----------------------------	| :------------ |
| `dhcp.lease4`	| `interface,device,ipv4,mac,hostname,duid,iaid` | A DHCPv4 lease has been assigned, renewed or changed (e.g. its hostname) |
| `dhcp.release4`| `interface,device,ipv4,mac,hostname,duid,iaid` | A DHCPv4 lease has been released or declined by a client |
| `dhcp.expire4`| `interface,device,ipv4,mac,hostname,duid,iaid` | A DHCPv4 lease has expired or has been removed |
| `dhcp.lease6`	| `interface,device,duid,hostname,ias,updated` | DHCPv6 leases of a client have been assigned, renewed or changed (e.g. their hostname) |
| `dhcp.release6`| `interface,device,duid,hostname,ias,released` | DHCPv6 leases of a client have been released or declined by the client |
| `dhcp.expire6`| `interface,device,duid,hostname,ias,expired` | DHCPv6 leases of a client have expired or have been removed |

`interface` is the logical interface name (e.g. `lan`) and `device` the name of
the network device (e.g. `br-lan`). `hostname` is only included if known,
`duid` and `iaid` of DHCPv4 leases only if the client used a DUID-based client
identifier.

The DHCPv6 notifications are sent once per client (`duid`) and interface, e.g.
once per handled message. `ias` lists all current leases (IA_NA/IA_PD) of the
client on that interface (empty if it has none left), `updated`, `released` or
`expired` the leases the notification is about. Each lease is a table with
`iaid` and `ipv6-addr` (IA_NA) or `ipv6-prefix` (IA_PD), the list of the
addresses/prefixes (`address`, and `prefix-length` for prefixes) last sent to
the client. Leases which are removed before they expire (e.g. because a static
lease has been changed) are announced via `dhcp.expire6` as well.

```
{ "dhcp.lease6": { "interface": "lan", "device": "br-lan",
                   "duid": "00030001020000000042", "hostname": "foo",
                   "ias": [ { "iaid": 1, "ipv6-addr": [ { "address": "fd00::abc" } ] },
                            { "iaid": 1, "ipv6-prefix": [ { "address": "fd00:0:0:10::",
                                                            "prefix-length": 62 } ] } ],
                   "updated": [ { "iaid": 1, "ipv6-prefix": [ { "address": "fd00:0:0:10::",
                                                                "prefix-length": 62 } ] } ] } }
```

These can be observed by running e.g. `ubus subscribe dhcp` on your OpenWrt
device.

Whenever the hostnames/addresses of the leases change (i.e. when the hosts
files are rewritten), odhcpd also sends a `dhcp.hosts.update` event without
parameters. It is sent as a regular ubus event (observable with
`ubus listen dhcp.hosts.update`) and also submitted to procd (via
`service event`), so it can be used as a procd service trigger, e.g.:

```
procd_add_raw_trigger "dhcp.hosts.update" 1000 /etc/init.d/foo reload
```

## NDP relay

The relay learns downstream IPv6 routes and answers proxy Neighbor
Solicitations (NS). Optional client observation, path verification and
repair are configured per downstream interface.

### Platform requirements

| Capability | Support and diagnostics |
| --- | --- |
| Linux IPv6 relay | Requires AF_PACKET, classic socket filters, IPv6 route and neighbor Netlink operations, and proxy NDP. |
| Packet type filtering | `PACKET_RECV_TYPE` is optional. `ndp_status.packet_type_filter` shows kernel support on the live socket. Userspace enforces the packet type policy in both cases. |
| Strict Netlink filtering | `NETLINK_GET_STRICT_CHK` is optional. Discovery and audit validate rows in userspace. `discovery_unfiltered_dumps` and `relay_unfiltered_dumps` count scans started without strict filtering. |
| Ubus diagnostics | Build with `UBUS` enabled for status, statistics and event history. |

### Downstream configuration

Add `option ndp_prime '1'` to the downstream `config dhcp 'lan'` section.
Keep the existing relay settings. Observation stays passive until both
gateway options are configured on the downstream interface. Use the
actual upstream gateway and the link-local next hop from the default route.

```uci
option ndp_prime '1'
option ndp_prime_gateway '2001:db8:1::1'
option ndp_prime_nexthop 'fe80::1'
```

Verification probes can refresh neighbor state. Removing both gateway
options and restarting odhcpd restores passive observation.
Update fixed addresses when the upstream /64 or default router changes.
Use `auto` for either address or both to discover them at runtime.
Discovery never writes addresses back to UCI.

```uci
option ndp_prime '1'
option ndp_prime_gateway 'auto'
option ndp_prime_nexthop 'auto'
```

Set `option ndp_prime_repair '1'` to enable create-only repairs with
verification and route learning. To stop observation, verification and
repairs, remove `ndp_prime` and reload odhcpd.

On builds with ubus, the following methods return per-interface data:

```sh
ubus call dhcp ndp_status
ubus call dhcp ndp_neighbors
ubus call dhcp ndp_stats
ubus call dhcp ndp_relay_events
```

### Solicitation handling and probe limits

When multiple relay interfaces share a device, one interface handles NS
packets, with priority given to the master. The master processes incoming
and locally generated solicitations. Local requests must match the interface
MAC and shared prefix. Local Duplicate Address Detection (DAD)
and requests for the router's own addresses do not trigger downstream
discovery.

The BPF filter rejects direct NS with hop limit other than 255 or
nonzero ICMPv6 code before queueing. These packets are excluded from
`rx`, `tx` and `invalid` counters. The socket filter reduces queue load.
In userspace, odhcpd validates the IPv6 and ICMPv6 headers, destination,
checksum and option lengths before admitting a solicitation.
Malformed packets count toward `invalid` on WAN or
`lan_ns_invalid` downstream. DAD requires a solicited-node destination
and forbids the source link-layer address option.

Each master has separate incoming and local TX budgets. Each relay
interface has an independent DAD budget.
Each downstream shares one non-DAD budget across both destination types.
Limits apply before fan-out, without suppressing
direct proxy responses or passive observation of valid LAN DAD.

| Origin | Triggers/s | Burst | Same-target cooldown |
| --- | ---: | ---: | ---: |
| Incoming WAN | 128 | 256 | 750 ms |
| Local WAN TX | 8 | 16 | 3000 ms |
| Downstream non-DAD per ingress | 32 | 64 | 750 ms |
| DAD per ingress | 16 | 32 | 750 ms |

Downstream `ndp_status` reports the `lan_ns_*` limits. Downstream
`ndp_stats` includes `lan_ns_budget`, `lan_ns_invalid` and `dad_budget`
even when client observation is disabled.

Only admitted targets start cooldowns. Rejected requests do not extend
them. Limits are compiled in. Inspect `ubus call dhcp ndp_status` under
the master interface for the policy. `ubus call dhcp ndp_stats` reports
raw rx/tx totals, discarded requests, direction and destination classes,
and cumulative socket drops. Within incoming/outgoing/dad_budget, admitted counts
requests, duplicate and rate_limited count suppressed requests, probes
counts actual LAN attempts for that class, and send_errors
counts failed sends. Counts reset when the master socket is recreated.

### Coalescing pending LAN neighbor resolution

With `ndp_prime` running, each downstream tracks up to 512 recent
successful probe sends to unknown global addresses in the master's /64.
Only ordinary incoming WAN multicast requests qualify, after normal
admission. The first request probes as usual. For the same master,
downstream and target, a repeat can share the outstanding lookup only
if an exact, nonblocking kernel query still reports `NUD_INCOMPLETE`.
Known clients, DAD, unicast, local TX, proxy answers and client
verification use their normal paths.

A slot expires after 3.5 seconds without extension. LAN address evidence,
a neighbor transition or loss of synchronization clears the wait.
Uncertain lookups and capacity exhaustion fall back to normal probing.
When resolution fails within 750 ms of a merged request, at most one
already admitted request is sent as a follow-up. It cannot schedule
another follow-up on its own. Failed addresses are not cached.

Both `ndp_status` and `ndp_stats` expose `flight_capacity` per downstream.
In `ndp_stats`, `flight_active` counts unexpired slots at read time and
`flight_high_watermark` records the largest simultaneous live count since
the observer started. Clearing slots preserves the peak. Replacing the
observer resets it. A full table increments `flight_full` after a successful
probe send and leaves that attempt untracked.

Downstream `ndp_stats` reports `flight_started`, `flight_merged`,
`flight_retries`, `flight_evidence`, `flight_expired` (expired on lookup),
`flight_full` and `flight_uncertain`. For a single downstream,
compare the change in `flight_merged` minus `flight_retries` with the WAN
`incoming.admitted` count over the same interval. This measures avoided
probe calls. Kernel NS retransmissions are separate.

Address lifetime renewals and unchanged observer reloads preserve
pending lookups. Removing a preferred /64 clears only targets no longer
covered on that master. Master changes affect that link's lookups across
LANs. A LAN identity change or loss on its observation sockets affects
only that LAN. Route Netlink loss invalidates all pending lookups.

In `ndp_stats`, `flight_resets` counts resets that removed at least one
unexpired entry on this LAN. It is the sum of `flight_reset_prefix`,
`flight_reset_interface`, `flight_reset_config` (observer replacement),
`flight_reset_socket` and `flight_reset_netlink`. `flight_reset_entries`
counts the individual live entries cleared. These reset counters follow
the logical LAN interface across observer replacement. Empty sweeps,
expired slots and individual resolutions or LAN evidence do not count.

### Unicast proxy replies

The relay can answer unicast NS from link-local and global IPv6 sources.
The destination must match the target, and the receiving interface must
have a kernel proxy entry for that target. Locally transmitted NS and DAD
never receive manual replies. Discovery rate limits and duplicate
suppression do not prevent valid proxy replies.

Under the WAN interface, `ndp_stats.unicast_global` counts candidates after
parsing and interface policy. Outcomes are `global_rejected`, `global_no_proxy`,
`global_lookup_errors`, `global_na_sent` and `global_na_errors`. A successful
send describes local socket acceptance. It cannot confirm remote delivery.

### Client observation and cache lifetime

The cache admits global addresses in a relay master's /64, excluding local
addresses. It learns from validated direct DAD solicitations, IPv6 source
headers and usable non-proxy kernel neighbors. Ordinary source capture
excludes direct neighbor advertisements and direct Echo replies carrying
the relay's eight-byte per-process probe cookie. The filter is independent
of source address selection and leaves unrelated Echo replies visible.
The source listener copies only the IPv6 header.
The verification listener reads direct NAs and Echo Replies. No packet log is kept.
Each interface holds up to 128 addresses. Distinct addresses may share a MAC.
Cache retention and client activity have independent clocks. A positive
observation (including a usable neighbor dump or a validated solicited LAN
NA) refreshes the 480-second cache lifetime. Expiry and prefix pruning run
every 10 seconds. A validated DAD or eligible source packet starts the
600-second client window; a verified LAN NA renews it for an active client.
This lets a reachable idle server remain active
while it answers the periodic verification NS. At 600 seconds the address
is inactive even if the kernel still knows it. The observer starts with no
client activity on restart.

* `ndp_status` reports current gauges. `client_active` excludes conflicts.
  `neighbor_only` counts usable mappings with no recent client activity.
  `neighbor_lost` counts formerly learned mappings now absent, excluding
  conflicts. An active client may have lost its mapping, so the gauges
  are not additive. `ndp_stats` retains cumulative transition counters.
* `ndp_neighbors` keeps `idle_s` for cache age since the last positive
  observation. It reports `client_active`, `client_idle_s`, `dad_idle_s` and
  `neighbor_idle_s` (including loss). Time fields without evidence are
  omitted. A passive client observation does not establish gateway reachability.
* `observed` means passive evidence only, including entries whose kernel
  mapping disappeared. `neighbor` means a usable kernel mapping was seen.
  Neither state implies a successful active gateway check.
* `conflict` means a different MAC claimed the address. The original mapping
  stays visible during a dispute. Each MAC change restarts a 30-second
  quiet period. After that period, a new source packet or valid DAD from
  the stable MAC starts a fresh binding without inheriting prior verification.
  Repeated neighbor dumps alone cannot resolve a dispute. Alternating MACs
  remain ineligible for repairs. These observations do not authenticate a
  client. A repair still requires a fresh solicited LAN reply.
* Counters cover the current observer lifetime. `neighbor_learned` and
  `neighbor_lost` count transitions. `capacity_drops` counts rejected
  observations, and `source_drops` counts packet socket drops sampled every
  ten seconds. Only trusted operators should have access to address/MAC data.

### Gateway discovery and path validation

Discovery requires a single preferred global /64 on the relay master.
A fixed gateway narrows the prefix selection. The main table must have
a matching IPv6 default route through a link-local router. The longest
matching source prefix wins, followed by the lowest metric. A fixed
next hop must match that route. The router's link-local neighbor must
have a usable MAC. For an automatic gateway, one global router neighbor
on that /64 sharing the next-hop MAC supplies a candidate. Multiple matching
addresses pause discovery. If the global entry ages out, keep the verified
gateway only for the same interface, /64, next hop and MAC. Recheck it with
Echo immediately and every 300 seconds while the entry is absent. Three
consecutive recheck failures pause the path. A lost next hop, a changed
default route or conflicting evidence invalidates the path immediately.

An explicit gateway takes priority, followed by a unique matching router
neighbor and then a previously verified binding on the same link.
If none is available, `ndp_prime_bootstrap` defaults to 1 and permits a
probe of the prefix's `::1` candidate. Set it to 0 to disable speculative
probes. A missing candidate then reports `bootstrap_disabled`. Observe
`bootstrap_enabled`, `bootstrap_probes` and `bootstrap_failures` in ubus.
For this probe, send one unicast Neighbor Solicitation to the known
router MAC. Require a valid Neighbor Advertisement for the
target with the Router and Solicited flags from that MAC and address.
Require the same NA check before reactivating a cached path after a pause.
If the gateway uses another address and has no neighbor entry, configure
its address explicitly and keep `ndp_prime_nexthop` on `auto`.

Before using a new path, odhcpd sends an Echo Request from the master's
own address and checks the reply against the interface, MAC, addresses,
checksum and a random token. A 10-second refresh checks the current route
and neighbor bindings. The daemon logs pauses and recovery. In `ndp_status`,
`gateway_source` reports `configured`, `neighbor`, `probed` or `cached`.
`gateway_check_age_s` measures time since the last successful path challenge.

`discovery_state` controls write eligibility in automatic mode.
`discovery` gives the specific reason. A verified router may remain visible
during an unknown scan. The `discovery_action` field groups diagnostics by
their handling. A reason change within the same policy retains the same
write restrictions. The diagnostic name alone never authorizes a repair.

| Action | Effect |
| --- | --- |
| `pending`, `settling` | Wait for verification or let route notifications settle. |
| `verified` | Allow the audit to evaluate clients and repair candidates. |
| `retry` | Preserve evidence, hold writes and retry within the fast retry budget. |
| `unavailable` | Preserve evidence and wait for the next maintenance pass. |
| `invalidate`, `internal_error` | Clear an invalid path. An inconsistent scan result is logged as an error. |

`repair_enabled` describes whether repair is currently allowed. A write still
requires an eligible client, a confirmed gap, a conflict-free plan and a
final context check.

| State | Behavior |
| --- | --- |
| `ok` | The path has been verified. Normal client checks and opt-in repair may proceed. |
| `unknown` | Preserve any previously verified path and client state. Continue read-only audits on that path and defer new writes. Examples include a partial dump, timeout, a multipath default involving the selected master, an overlapping source prefix longer than /64, more than 16 candidate routers or a pending challenge. |
| `invalid` | Invalidate the path and pause active checks. Examples include a missing default, next-hop MAC change, lost prefix, conflicting bindings or three consecutive failed **active challenges**. |

Default route scans and change notifications use the same interface and
source-prefix checks. A multipath group entirely on other links is ignored.
An applicable group or one with unreadable next-hop membership defers writes
until a fresh scan can establish a single path. No ECMP member is selected.

Transport failures get up to two fast retries at two-second intervals.
Repeated scan failures remain unknown and use the normal ten-second
refresh. Unsupported snapshots use the normal refresh immediately.
A matching complete snapshot releases the write hold when any required
challenge has also succeeded. See `discovery_scan_streak` and
`discovery_scan_errors` for the current streak and cumulative scan errors.
Without a verified path, `mode=discover` keeps passive observation active.

A partial configuration update omitting both addresses preserves the pair.
An incomplete or invalid replacement clears both and disables active checks
and repairs until a valid pair is supplied.

When a shared prefix disappears, pause verification and repairs immediately.
Retain candidates for up to 30 seconds before expiry at the next maintenance
pass. `ndp_neighbors.prefix_suspended` indicates the pause. A returning prefix
requires fresh verification. `last_verified_age_s` is historical evidence only.
The grace period does not extend client activity or cover observer destruction.

### Client reachability checks

* For active, non-conflicting clients in the gateway /64, send a unicast
  NS from the LAN link-local address to the observed MAC and IPv6 address.
  Require a solicited NA on that interface from the same MAC, with matching
  target and destination, valid checksum, hop limit 255 and consistent
  target link-layer options. Concurrent NS requests can share an NA.
* After a LAN reply, require a usable client mapping and a known next-hop
  MAC learned via Netlink on the relay master. Send one ICMPv6 Echo Request
  from the client IPv6 address to the configured gateway through that MAC.
  Match the Echo Reply on the upstream interface against the router MAC,
  both IP addresses, checksum and a fresh 12-byte random token. This tests
  the return path to the WAN interface, not delivery to the LAN client.
* Each downstream allows one transmission per second. LAN and gateway
  response deadlines are 3 and 5 seconds. Retry failures after 30 seconds
  and recheck successful pairs after 300 seconds while active. Client
  inactivity, conflict or neighbor loss invalidates the result.
* In verification mode, check `ndp_status.nexthop_ready`, `lan_confirmed`
  and `gateway_confirmed`. Inspect per-address verification and reply ages
  in `ndp_neighbors`. The `ndp_stats` counters cover probes, replies,
  timeouts, skipped checks, send errors and packet drops over the observer
  lifetime. Compare successive snapshots for interval totals.

### Relay integrity monitoring

Verification mode automatically audits active, non-conflicting clients in
the gateway /64. The auditor uses a separate nonblocking route Netlink
socket for three GET dumps.
The socket requests a 4 MiB receive buffer and strict dump filtering for
the main IPv6 routing table and the two neighbor interfaces. Check
`relay_rcvbuf` (kernel-reported SO_RCVBUF bytes) and `relay_strict_dump` in `ndp_stats`.
Userspace validates rows even on kernels that ignore filters. The first
failure of each audit outage is logged. After a failure, `ndp_stats` retains
`relay_last_failure`, `relay_last_failure_step` and `relay_last_errno`
(zero for failures without a system error), including after recovery. Creating a
verifier queries the next hop directly, with retries every ten seconds
while unresolved.

* Check the downstream IPv6 neighbor against the observed MAC and a usable
  state (REACHABLE, STALE, DELAY, PROBE or PERMANENT). Require a main-table
  unicast /128 on that LAN, excluding temporary metric 128 probes, and an
  exact NTF_PROXY entry on the relay master.
* Coalesce relevant notifications for 350 ms. LAN replies and Netlink
  overruns also request a scan. A ten-second fallback covers missed changes.
  Discard interrupted or incomplete scans. Failed or stale snapshots (20 s),
  or missing master context, report unknown. Snapshots span three successive
  kernel queries and can briefly reflect a transition.
* A gap causes a follow-up scan and can advance the regular rate-limited
  LAN verification. A repair candidate requires another incomplete sample
  in a later monotonic second and a matching solicited LAN NA received
  after the gap opened, less than 30 seconds old. Record at most one
  repair_needed event per continuous gap. Silence, conflict and expiry
  never establish recovery. A restored event only records observed
  completeness, without attributing the change to any service.
* `ubus call dhcp ndp_status` lists relay_complete, relay_incomplete and
  relay_unknown. repair_needed is a subset of incomplete, not an action.
  `ndp_neighbors` shows individual checks and missing components.
  `ndp_stats` counts scans, errors, address checks and transitions into
  each missing state.
* `ubus call dhcp ndp_relay_events` returns the last 64 transitions per LAN
  in memory, oldest first. IDs and ages are relative to the observer
  lifetime. Restarting or recreating the observer clears this history.
  A changed event records a different set of missing components.
* When the 600-second client activity window ends during a LAN wait,
  `expired_waiting_lan` records the last observed missing components
  with reason `client_inactive`. The per-LAN counter of the same name in
  `ndp_stats` increments once per expired wait. This event issues no write
  and counts as neither a repair failure nor a recovery. The last decision
  must be `wait_lan` with no post-gap reply or previous repair candidate.
  Conflicts, prefix suspension and blocked decisions are excluded.
  `repair_wait_lan` counts only gaps that opened in the wait state.
  A new observation after inactivity starts a separate activity window.

### Create-only repairs

In verification mode, odhcpd previews eligible operations by default. Set
`option ndp_prime_repair '1'` on the downstream interface to enable
create-only repairs. Normal NDP relay learning, temporary probe routes
and direct NA responses remain independent of this switch. Changing the switch
recreates the observer and resets its counters.

Opt-in requires a working verifier, route learning, a current master
and an active conflict-free client. Only a persistent gap with a fresh
post-gap LAN reply qualifies. A conflicting /128, unusable existing
neighbor or MAC mismatch blocks creation. No deletes or replacements.
Each scan can request at most one exclusive creation per downstream
per monotonic second. Recheck before progressing from a missing LAN
neighbor (STALE) to a metric-1024 /128 to a WAN proxy. Try each part
at most once per continuous gap. A failed step does not trigger a
blind retry or rollback of unrelated state.

* `ndp_status` reports effective `repair_enabled` and `repair_pending`.
* In `ndp_relay_events`, `decision` and `planned_action` describe the plan.
  `action` lists only attempted operations. A final guard veto retains
  `decision=create` with `result=skipped`, an empty action and a reason.
  `repair_blocked` sums `repair_plan_blocked` and `repair_guard_blocked`.
  Neither counts as a write attempt. A deferred decision retains the
  planned part without consuming the per-gap attempt. Pending writes
  carry their own address, MAC, part and event ID. Confirmation updates
  the counters even if the 64-entry display history has wrapped.
  A short gap can close before any operation qualifies. Preview decisions
  identify the next missing component without sending a Netlink write.
* `ndp_stats` separates waits, blocked decisions and previews from attempts
  by component, acknowledgments and errors. The next complete dump checks
  the acknowledged part (verified or missing). A failed or unavailable
  check is unknown. Restored after write records full observed recovery
  after an acknowledgment. Other services may have contributed.

### Socket buffers and diagnostics

For a downstream relay, the default `ndp_sndbuf_kib` request is 1024 KiB.
On Linux this normally gives a 2 MiB send buffer on the ICMPv6 probe
socket. Set the option to 0 to retain the kernel default. A change of
the effective request reopens the interface's NDP sockets on reload.
The master interface retains the OS default. This option leaves the
probe rate, address discovery and system-wide sysctls unchanged.

The route event listener requests 4 MiB of receive space (normally 8 MiB
reported by Linux). Kernel limits may reduce either buffer. Check info
logs for actual sizes and ten-minute probe totals. The send error count
includes all failed probe sends. Overrun warnings count notifications,
not the number of lost messages. After receive loss the daemon requests
an IPv6 address refresh and a delayed neighbor refresh. This is a
best-effort replay of existing entries, not validation of silent hosts.

### Relay maintenance and failure handling

The timing and capacity defaults are grouped in `src/ndp-limits.h`.
WAN admission and pending lookups use milliseconds. Client activity,
neighbor retention and repair evidence use monotonic seconds. The kernel
neighbor GC settings are independent of these daemon limits.

* Packet validation rejects malformed input before admission. An uncertain
  neighbor query increments `flight_uncertain` and sends an ordinary probe.
  It never proves that a target is absent.
* Path diagnostics retain their individual ubus names. Seven policies in
  `ndp-path.c` control state, log severity and retries. An unknown automatic
  path suspends writes. Two fast retries are available for transient scan
  errors, followed by periodic maintenance. A confirmed contradiction
  invalidates the path. A cached or guessed gateway still requires validation.
* Client verification and audit share the same active-client and gateway
  prefix checks. Echo requires LAN evidence less than 15 seconds old.
  A missing component needs a fresh LAN reply and a second snapshot before
  repair. The final write guard checks the current context again, creates
  exclusively and records the pending write independently of event history.
  A subsequent complete dump determines the result.

## NDP tests

The daemon and host tests link the same `ndp-core` library. Run the
portable tests with a C11 compiler and CMake, without an OpenWrt SDK.
Linux builds also exercise route dumps and notifications using synthetic
rtnetlink messages, without modifying the host routing table.

```sh
cmake -S . -B build-ndp -DNDP_TESTS_ONLY=ON
cmake --build build-ndp
(cd build-ndp && ctest --output-on-failure)
```

On Linux with daemon build dependencies installed, run the integration
tests separately. They exercise write guards, link changes, a read-only
loopback neighbor query, serialized health and DHCPv6 lease handover
across DUIDs.

The `ndp-netns` test needs permission to create a Linux network namespace
and access to `/dev/net/tun`. It creates two private TAP devices, exercises
socket recreation and observer replacement, and waits for two real
neighbor failures to verify a single follow-up. CTest reports a skip when
network namespace creation is unavailable. The test never falls back to
the caller's network namespace.

```sh
cmake -S . -B build-integration -DNDP_INTEGRATION_TESTS=ON
cmake --build build-integration
(cd build-integration && ctest --output-on-failure)
```

To run the socket option smoke test without root privileges:

```sh
cc -std=c11 -Wall -Wextra -Werror tests/relay-buffer.c -o ./build-relay-test
./build-relay-test
```
