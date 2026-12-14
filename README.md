# Flow

Flow enables [BGP Flow Specification (flowspec)](https://www.rfc-editor.org/rfc/rfc8955.html) on Linux software routers/firewalls. It acts as a sink that receives routes from another BGP speaker and transforms flowspecs into [nftables](https://wiki.nftables.org) rules and kernel routing tables via [rtnetlink(7)](https://www.man7.org/linux/man-pages/man7/rtnetlink.7.html).

It:

- executes BGP flowspec on Linux, using nftables and rtnetlink;
- enables what previously can only be done on commercial routers or [bulky routing software](https://frrouting.org) on lightweight Linux systems.

It doesn't:

- work as a full-blown BGP client; you will need another BGP implementation (likely running on the same node) like [BIRD](https://bird.network.cz), [OpenBGPD](https://www.openbgpd.org) or [GoBGP](https://osrg.github.io/gobgp/) to peer with others;
- allow multiple BGP sessions, only one-on-one;
- initiate BGP session actively;
- currently support VRF and VPN routes.

**Flow has yet to be tested thoroughly and not suitable for production for now. Use and test at your own risk!**

## Implemented RFCs/Drafts

- [RFC 8955](https://www.rfc-editor.org/rfc/rfc8955.html): Dissemination of Flow Specification Rules, except:
  - VPNv4 flowspec routes
  - `rt-redirect` traffic action
  - Validation procedures
- [RFC 8956](https://www.rfc-editor.org/rfc/rfc8956.html): Dissemination of Flow Specification Rules for IPv6, except:
  - VPNv6 flowspec routes
  - `rt-redirect-ipv6` traffic action
- [draft-ietf-idr-flowspec-redirect-ip-16](https://www.ietf.org/archive/id/draft-ietf-idr-flowspec-redirect-ip-16.html): BGP Flow-Spec Redirect-to-IP Action, except:
  - Load-sharing across multiple targets
  - Cross-AFI copying
  - Interaction with VRF redirection
  - Validation procedures

## Usage

Run Flow with default settings that listens to wildcard with port 179, local AS 65000, router ID 127.0.0.1, and no restriction to the other BGP speaker:

```console
# flow run
```

Allow only local AS (IBGP) and IPv6 loopback incoming IP for peer, and change listening port to 1179:

```console
# flow run -b [::]:1179 -l 65001 -r 65001 -a ::1/128
```

By default, Flow creates regular chains in the `ip` and `ip6` families for you to attach manually. Reserve both configured chains for Flow. It flushes their rules at startup, preserving jumps to them from other chains. Use `--hooked` to attach both chains to `prerouting` so Redirect-to-IP can mark packets before the routing decision. The default `--hook-priority` is `-150` (mangle), before destination NAT.

For redirects, reserve the routing tables Flow allocates starting at `--init-table-id` (default `0xffff0000`) and their matching packet marks exclusively for Flow. Before allocating a table, Flow clears its IPv4 and IPv6 routes, including any left after an unclean shutdown. Flow owns the IPv4 and IPv6 policy rules at `--rt-rule-priority` (default `100`) whose mark and lookup table both equal an allocated table ID. On allocation, Flow replaces any rules with that identity with one unrestricted rule per family.

The configuration options can be stored in a file and passed directly to Flow using the `-f` option:

```console
# flow run -f flow.conf
```

```
# flow.conf

# Each line is exactly one argument without `--`, and spaces are preserved as-is.
# Empty lines and lines starting with '#' are ignored.

bind=[::1]:1179
local-as=65001
remote-as=65001

# The prefix length can be omitted if it contains only one IP
allowed-ips=::1
```

Configure the remote BGP speaker so it connects and sends flowspecs to Flow. You may need to enable multihop if they are connecting through loopback. For example in BIRD:

```
flow4 table myflow4;
flow6 table myflow6;

protocol bgp flow {
  local port 1180 as 65001;
  neighbor ::1 port 1179 as 65001;
  multihop;

  flow4 { table myflow4; import none; export all; };
  flow6 { table myflow6; import none; export all; };
}
```

Show information of currently running Flow instance:

```console
# flow show
```

## Building

Just use your general Cargo workflow:

```console
$ cargo build
$ cargo run
$ cargo xtask sudo run -- run  # short for:
$ cargo --config "target.'cfg(target_os = \"<your OS>\")'.runner = 'sudo -E'" run -- run
```

To generate manpages and shell autocompletions into target/assets directory, run:

```console
$ cargo xtask gen
```

## Running Tests

Intergration tests involve exchanging information with BGP daemons and modifying kernel network interface. For example, on Linux, install BIRD (>2.x), ExaBGP (>4.x) and use [`unshare(1)`](https://www.man7.org/linux/man-pages/man1/unshare.1.html) to run the full sets of tests:

```console
$ cargo xtask unshare test  # shortcut for:
$ cargo --config "target.'cfg(target_os = \"linux\")'.runner = 'unshare -rn'" test
```

If `unshare` or similar unprivileged isolation methods are unavailable, be careful when running tests with root, since modifications to host network may not be completely reverted in test code:

```console
$ cargo xtask sudo test  # shortcut for:
$ cargo --config "target.'cfg(target_os = \"<your OS>\")'.runner = 'sudo -E'" test
```

Or, skip integration tests and run only unit tests:

```console
$ cargo test -- --skip integration_tests
```

BIRD and ExaBGP path can be specified via the `FLOW_BIRD_PATH` environment variable:

```console
$ FLOW_BIRD_PATH=/path/to/my/bird FLOW_EXABGP_PATH=/path/to/my/exabgp cargo <...options> test
```

## Future Work

- **Programmatic handling**: custom traffic filter actions and route handling (not limited to flowspecs)
- [**Validation procedure**](https://www.rfc-editor.org/rfc/rfc8955.html#name-validation-procedure): currently this can (and should) be done from the connecting BGP speaker, but for the sake of completeness and also future programmability it could also be done here
- **VPN routes and VRF redirection**: does not have many knowledge right now, but certainly doable
- **\*BSD support**: provide an alternative to Linux; first FreeBSD (that uses `pf` and reuse existing rtnetlink code), and then OpenBSD ([route(4)](https://man.openbsd.org/route.4))

## License

Flow is licensed under the BSD 2-Clause License. See LICENSE file for detail.
