deadman
=======

deadman monitors host status using ICMP echo and native TCP probes.
It was originally designed for Interop Tokyo ShowNet and is useful for
temporary networks such as conferences and events.


![demo](https://github.com/upa/deadman/raw/master/img/deadman-demo.gif)

How to use
==========

Clone this repository and then run.

	$ git clone https://github.com/upa/deadman
	$ cd deadman
	$ ./deadman deadman.conf


To change the targets, modify or create a config file.

	$ cat deadman.conf
	google          173.194.117.176
	googleDNS       8.8.8.8
	---
	kame            203.178.141.194
	kame6           2001:200:dff:fff1:216:3eff:feb1:44d7

`deadman` probes targets asynchronously by default. Use `--sync` to
probe them one at a time. `-a` and `--async-mode` are still accepted for
compatibility but have no effect.

Each line in the config file indicates a target host. Ping options,
specifying source addresses and using netns, etc, are noted on the
deadman.conf. For example, ping via a remote host through ssh is
implemented.

	google-via-ssh  173.194.117.176 relay=X.X.X.X os=Linux

This line means sending ping to a google server via the remote server
X.X.X.X. username and ssh-key for the remote host can be specified by
_user=USER_, _key=KEYPATH_. Other ssh attributes follow user's
environment executing deadman.

You can also use `---` to display the separator.
It's useful for grouping the targets.

When the target list is taller than the terminal, use Up/Down or `k`/`j`
to scroll one row, Page Up/Page Down to scroll a page, or Home/End to
jump to the first/last page. Separators scroll with the targets. Targets
outside the visible range are still probed and logged. Press `r` to
reset the displayed probe history.

The `-s` option sets the RTT scale for the history bars (default: 10 ms).

You can send deadman a SIGHUP to have it reload its configuration file.
When this happens, existing entries will not lose their history.

TCP targets
-----------

Set `tcp=dstport:N` on a target to connect to port `N` instead of using
ICMP. Use an IP address (IPv4 or IPv6) or a hostname. Hostnames are
resolved for every probe. TCP probes do not require `hping3` or root,
and their displayed addresses include the port.

    web      web.example.com  tcp=dstport:443 check=tls
    status   192.0.2.10       tcp=dstport:8080 check=http,/health,200
    dns      192.0.2.53       tcp=dstport:53 check=dns,example.com,192.0.2.

Without `check=`, a successful TCP connection is enough. An optional
comma-separated `check=` on the same line also requires the specified
application-layer check to pass:

| Check | Success condition |
| --- | --- |
| `check=tls` or `check=tls,SNI` | TLS handshake with a trusted certificate matching the target address or the specified SNI name. |
| `check=tls-insecure` | TLS handshake without certificate verification. |
| `check=http,PATH,CODE` | HTTP GET returns exactly `CODE`. |
| `check=https,PATH,TEXT` | HTTPS GET without certificate verification returns 200 and the response body contains `TEXT`. |
| `check=dns,NAME,PREFIX` | Both UDP and TCP return A records, and every address starts with `PREFIX`. Use `*` to accept any nonempty answer. |

RTT measures only the TCP connection, not name resolution or the
application check. Connecting has a 2-second limit; the entire probe
has a 3-second limit.

Negative tests with `expect=fail`
---------------------------------

Use `expect=fail` for paths that should be blocked. It reverses the result
of an ICMP or TCP probe, including any `check=`: a failed probe is green
and does not count as loss; an unexpected success is red and counts as
loss. A green result confirms the probe failed, not why it failed.

    neg-proxy-tcp8866  10.0.16.4  tcp=dstport:8866 expect=fail
    neg-endpoint-icmp  10.0.3.8   expect=fail
    neg-sni-tcp443     10.0.2.53  tcp=dstport:443 check=tls,wrong.contoso.example expect=fail

Negative targets have `!` before their displayed address and show `0`
for RTT on screen and in logs, with `-` for an expected failure in the
history. `expect=ok` is the default. Changing the expectation on reload
starts a new history for that target.

Example: monitoring Azure from on-premises
------------------------------------------

[`examples/azure-onprem.conf`](examples/azure-onprem.conf) monitors an
Azure environment from an on-premises network over site-to-site VPN.
All addresses and names in it are fictitious; copy it and replace them
with your own.

    $ cp examples/azure-onprem.conf my-azure.conf
    $ ./deadman -s 50 my-azure.conf

It covers these targets, grouped with `---`:

| Group | Targets | How they are checked |
| --- | --- | --- |
| On-premises gateway | Gateway, on-premises DNS | ICMP; DNS answers for Azure private names start with the private prefix |
| Virtual WAN platform | Azure Firewall, VPN Gateway instances, BGP peer inside the tunnel, Private DNS Resolver inbound endpoint | ICMP; VPN Gateway `/healthprobe` returns the instance name; TCP 179 inside the tunnel; DNS answers start with the private prefix |
| Azure VMs | Service port, WinRM over HTTPS | HTTP status code; TLS handshake on 5986 |
| Azure Bastion | Public IP | ICMP; TLS certificate matches the Bastion host name |
| Private endpoints | Azure Monitor Private Link Scope, Azure Monitor workspace, Key Vault, Storage, Azure Arc | TLS certificate matches the service host name on 443 |
| Negative tests | Restricted proxy port, blocked private endpoint, wrong TLS server name | Expect the TCP probe or TLS check to fail |

Lessons from testing this setup, also noted in the file:

- A TCP connect alone is misleading. Azure Firewall application rules
  complete the TCP handshake even for blocked flows, so use `check=`
  for important targets.
- Private endpoints do not answer ICMP. Use `tcp=dstport:443` with
  `check=tls,FQDN`.
- Use `check=dns,NAME,PREFIX` to confirm that private names resolve to
  private addresses.
- Probe an address inside the tunnel, such as the VPN Gateway BGP peer
  on port 179, to confirm the tunnel works. The gateway health probe
  only shows that the instance is healthy.
- Do not monitor RDP (3389). On-premises IPS features may treat frequent
  3389 connections as a port scan and temporarily block RDP to the VM.
  Use WinRM over HTTPS (5986) or another service port.
- Use `expect=fail` to monitor paths that should stay blocked.


License
=======

MIT


Contact
=======

upa@haeena.net
