# Architecture and recovery

## Components and trust boundaries

| Process | Connectivity and privileges | Persistent data |
|---|---|---|
| NAS Core | Unprivileged Python service, host networking for source-bound WireGuard API connections, no Linux capabilities, read-only root filesystem. Reads the discovery snapshot and calls the local Unix networking API. | Private SQLite store in the core-data volume. |
| NAS network helper | Host network namespace, NET_ADMIN and NET_RAW. Fixed networking operations on a group-restricted Unix socket. Shares the host xtables lock. | network-data volume with private key, owner ID, canonical configuration, public peer .env mirror, previous configuration and in-flight journal. |
| Discovery collector | UID 65532, no network, no Linux capabilities, no Docker socket. Accepts lifecycle signals and translates structured Docker metadata into a snapshot. | Volatile inventory output with a timestamp. |
| Docker metadata gate | No network, no Linux capabilities. The only container with the Docker socket. Its private Unix protocol accepts exactly two fixed messages. These issue GET /containers/json or GET /events with fixed container filters and a bounded duration. | Private IPC socket. |
| VPS web and API | Dedicated system user, no Linux capabilities, localhost admin listener. The machine API listens on the configured tunnel address, accepts only the configured peer address and requires a separate credential after pairing. | /var/lib/portman-unified-web, mode 0700. |
| VPS network helper | Separate systemd service with NET_ADMIN and NET_RAW. Explicitly typed network operations. Commands use argument vectors. No shell command input exists. | /var/lib/portman-unified-net, mode 0700. |

The trusted Docker gate can physically access the powerful daemon socket. The read-only mount flag does not limit Docker API methods. The boundary comes from isolating the consumer and exposing only fixed operations, with no caller-supplied HTTP paths, methods, headers or bodies. The UI has access to neither the gate nor the daemon socket. Operators requiring daemon-enforced restrictions can apply Docker authorisation policy in addition.

## Authentication and secrets

Admin passwords use salted scrypt. Opaque browser sessions expire after eight hours. Their tokens are hashed in SQLite. Mutations require the same-origin JSON client, a session-specific CSRF token and an accepted Host. Externally configured HTTPS origins also require Secure cookies. The local browser setup uses an SSH tunnel. The service does not terminate TLS itself.

Cloudflare has a different password plus RFC 6238 TOTP, a one-hour elevation bound to the browser session, persistent rate limits and a last-used timestep to reject replay. The token and TOTP secret stay in the private Core database. Filesystem permissions and host/dataset encryption protect secrets at rest. The database and key backups are sensitive. Host root can read them.

Each peer generates its WireGuard key locally with wg. The browser receives the public key. Pairing generates a high-entropy, five-minute code. Redemption consumes its hash and rotates the API token in one SQLite transaction. The Agent stores a token hash bound to the configured NAS WireGuard public key. Core stores the token server-side bound to the VPS public key. Transport confidentiality and server identity come from WireGuard. The client verifies the route selected for its local source address before sending the token. The Agent has a narrow INPUT rule for the managed interface, address and TCP port 49172. Provider firewalls need only the selected public WireGuard UDP endpoint. API protocol mismatches are rejected.

## Networking and discovery

The NAS helper intentionally shares the Linux host network namespace. An isolated bridge-only helper would install policy routes inside its own container and would not steer traffic from existing game containers on the host. This is a privileged architectural choice. UI, discovery and socket permissions limit who can invoke it.

Each managed interface carries a per-installation ownership alias. Validation checks interface ownership, addresses, route overlap, listen ports, routing-table conflicts, forwarding state and competing iptables DNAT. Changes require the expected revision. Linux rules live in PMU_PRE, PMU_NAT, PMU_FWD and PMU_IN and use tagged jumps. Portman checks a per-table restore with --test, then applies a targeted --noflush batch. Traffic unrelated to a managed match returns to the existing chains. Source NAT on forwarded inbound traffic ensures replies return through the VPS. The destination sees the tunnel address as the client.

iptables offers a transaction per table, not a cross-table or cross-host transaction. A network apply journals its old and proposed state before mutation. Failure restores the old state, and a helper restart processes interrupted work. If recovery also fails, the journal is retained for inspection and new writes stop. Kernel rules continue forwarding when the web UI or helper stops. After a host reboot the helper replays persisted network state. No interface is taken over from an existing WireGuard installation.

Steam uses a separate source rule and routing table. Home traffic from the dedicated subnet bypasses Docker's ordinary outbound masquerade on the WireGuard path. VPS forwarding and WAN masquerade are constrained by that subnet. Broad WireGuard AllowedIPs on the NAS apply only to the managed peer. The implementation uses wg and ip directly without wg-quick automatic main-table routes. Source-policy ownership is recorded separately for rollback.

The collector reads running containers, host and private port mappings, binding addresses, network mode, names and selected Compose/image labels. Docker events trigger reconciliation, with periodic full refresh after missed events. A host-networked service may bind ports Docker cannot enumerate. Its host-network status is displayed; a manual watch can represent a known port. A published port on a specific non-tunnel address cannot be prefilled as a tunnel-address forwarding destination. If routes to that address exist, create an explicit validated custom mapping.

TrueNAS 25.04 app.query exposes named app workloads, container IDs and host-port metadata. Calagopus allocations describe assigned IP/port pairs and its Wings service creates game containers independently. The implemented discovery source is the running Docker inventory. An allocation alone is insufficient evidence that a service is listening. Panel display-name enrichment and appliance API credential handling are outside this build. A UUID container name can therefore appear in Discoveries.

## Cloudflare consistency

Resource creation uses exact provider-returned IDs plus per-record comments for ownership. A matching pre-existing record is referenced without taking ownership. A matching record already owned by another Portman entry can be shared until the final entry releases it. Cleanup compares current contents and comments and checks visible in-zone dependencies. Cloudflare cannot enumerate every external DNS consumer. Conflicting A and CNAME targets and independent changes are reported.

Writes to remotely managed Tunnel ingress use read/modify/write, preserve the entire configuration, insert exact hosts before wildcards, retain the catch-all and recheck the version before the PUT. Cloudflare's configuration update is a full replacement. An external writer can still race the final GET and PUT. Avoid concurrent dashboard edits during a tunnel change. A changed or uncertain route retains its DNS relationship for manual inspection. Locally managed tunnel files are inspected and maintained on their connector host.

## Offline recovery

1. Use a trusted console or SSH session. Stop the affected web service and network helper before restoring their private state. On the VPS these are portman-unified-agent and portman-unified-net. On the NAS stop the core and network Compose services. Existing kernel forwarding survives the stop.
2. Snapshot the current directories first. Restore a matching SQLite backup as portman.sqlite in the original web data directory. Retain its original owner (the web service account) and mode 0600. Restore the network archive into an empty private replacement directory with the original network-data ownership, then switch directories while the helper is stopped. A clean replacement avoids carrying stale journals or newer .env files into an older snapshot.
3. Restore the same key and owner ID to the same host. A managed interface or chain with a different ownership marker requires inspection. Preserve any unrelated or legacy network stack. For a clean disaster-recovery rehearsal start from an empty disposable host.
4. Start the networking helper first. Inspect the status and recent service logs. Start the web service, then verify handshakes, policy routes, enabled rules and a new TCP/UDP connection. Pair again if restoring the two hosts from different points in time.
5. Restoring a database can restore previously valid sessions. Reset the administrator password and revoke or rotate the Agent credential before reopening access after a security incident.

For a Core password reset, use `docker compose run --rm --no-deps core core password`. For the Agent, run the following from /opt/portman-unified/current as root. The password command invalidates existing browser sessions.

```sh
runuser -u portman-unified -- env PORTMAN_DATA=/var/lib/portman-unified-web /usr/bin/python3 -m shared.server agent password
```

If the Cloudflare authenticator is lost, `docker compose run --rm --no-deps core core recover` requires local administrative access and an explicit RESET confirmation. It clears enrolment and invalidates browser sessions. Re-enrol immediately.

## References

- [Existing Portman source](https://github.com/boony-moony/portman/blob/main/app.py)
- [TrueNAS 25.04 app workload schema](https://api.truenas.com/v25.04/api_events_app.query.html)
- [Calagopus Wings](https://calagopus.com/docs/wings/overview) and [allocation model](https://calagopus.com/docs/wings/next-steps/setting-up-allocations)
- [Docker host networking](https://docs.docker.com/engine/network/drivers/host/) and [Docker firewall rules](https://docs.docker.com/engine/network/firewall-iptables/)
- [WireGuard routing and namespaces](https://www.wireguard.com/netns/)
- [Cloudflare DNS records API](https://developers.cloudflare.com/api/resources/dns/subresources/records/) and [remotely managed Tunnel configuration updates](https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/subresources/configurations/methods/update/)
