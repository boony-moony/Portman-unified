# Review build verification

**Build 0.1.0 · 7 December 2026**

The successor is implemented in a separate source tree. The existing Portman repository was inspected through GitHub. Development did not contact the live NAS, VPS, Docker daemon on TrueNAS or Cloudflare account. Publishing is an explicit manual release action.

## Executed checks

| Area | Evidence from this review |
|---|---|
| Backend | 45 Python tests passed on macOS with Python 3.14. The suite exercised the actual HTTP handlers using an in-memory transport, credentials, sessions, CSRF, host/origin restrictions, atomic pairing redemption, compatibility rejection, state retention, backup and recovery. |
| Discovery and groups | Structured Docker mappings, internal versus published ports, host networking, watch/ignore, group CRUD, conflict checks, ownership of manual marks, deduplication and the metadata gate's exact Docker operations passed. |
| Networking logic | Tests covered protocol and destination validation, edit revisions, overlapping rules, SSH/WireGuard protections, native NAT detection, generated DNAT/FORWARD/MASQUERADE specifications, owned chain cleanup and recovery from interrupted writes. These tests exercised the planner and fault-injected backend. |
| Steam | Two-host success, compensation after the second host failed, process interruption and preservation of newer edits passed against independent in-process host states. |
| Cloudflare | A deterministic provider double exercised Java SRV, UDP, Geyser, forwarding, paginated listing, shared and externally referenced records, drift detection, partial cleanup, preserved Tunnel settings and catch-all ordering. |
| Interface | 16 JavaScript DOM scenarios passed, covering all nine Core pages, all three Agent pages, populated edit versus blank create, discovery prefills, manual unmark and signed-out rendering. The UI uses the supplied Classic stylesheet and production UI code. |
| Packaging | Docker Compose configuration, installer shell syntax, JavaScript syntax, Python compilation and ZIP integrity were checked. The source distribution contains the installer, Dockerfile, Compose manifest, release workflow, tests and documentation. |

## Outstanding verification

**Real Linux packet flow remains the release gate.** The available Mac workspace denied listening sockets and Docker Desktop's local engine socket was unavailable. The attempted Docker run stopped before the image build. This review therefore has no observed Linux WireGuard handshake, on-wire forwarding result, Steam public source address or successful systemd installation. The included suite starts real isolated Linux peers and performs those networking checks. The systemd installer still needs a separate fresh Debian/Ubuntu VM rehearsal.

1. On a disposable Linux Docker engine, run `sh tools/linux-review.sh`. It builds the candidate image and creates isolated VPS, NAS, game and public-client network namespaces. The assertions cover pairing, both inbound transports, outbound Steam source address, management downtime, persistence and rule removal. Alternatively, run `sudo python3 tests/linux_integration.py` on a disposable Linux VM with wg, ip, ss, iptables, mount and unshare installed.
2. Rehearse the native installer, update fallback and private backup restore in a clean systemd VM. Check a real browser on desktop and mobile. The DOM suite verifies interactions but does not measure font rendering, touch ergonomics or pixel alignment.
3. Validate the Compose stack on a disposable TrueNAS SCALE system matching the intended release. Check volume permissions, host networking, the host's xtables backend, kernel modules, DNS, forwarding sysctls, Docker inventory and coexistence with another WireGuard interface. Existing Docker and native nftables policies can affect which traffic the host accepts.
4. Use a disposable Cloudflare zone and remotely managed tunnel to verify actual token scopes, record creation, explicit partial deletion, Geyser behaviour and ingress round trips. The provider's external concurrency window is documented in the architecture notes.

## Deliberate implementation choices

- Linux networking currently supports IPv4. Discovery can show an IPv6 bind, but IPv6 DNAT and IPv6 WireGuard endpoints are outside this build.
- The compatibility contract uses an explicit API protocol major. Core and Agent expose their package versions separately.
- Existing WireGuard configurations can be inspected through public kernel metadata. Migration uses a separate managed tunnel. Private key import and automatic takeover are excluded.
- Discovery uses Docker metadata and events. TrueNAS workload and Calagopus allocation APIs were investigated. Direct panel display-name enrichment is not implemented.
- Cloudflare's remotely managed Tunnel configuration API performs whole-config replacement. Portman preserves unrelated fields and rechecks the remote version before writing. A simultaneous external edit can still race the final update.
- The native VPS terminal is a read-only diagnostic command catalogue. Interactive shell access continues through the operator's own SSH account.
- DNS credentials and backup material are protected by filesystem ownership and restrictive modes. Encrypted storage and off-host backup protection depend on the deployment.
