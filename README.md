# Portman Unified

Portman Unified connects a TrueNAS SCALE host and a Linux VPS. The NAS Core discovers services and manages port groups, forwarding, Steam routing, firewall policies and Cloudflare. The VPS Agent applies networking changes and has a small administrator interface for pairing and diagnostics.

This is the **0.1.0 review build**. [Read the verification report](docs/verification.md) before evaluating it for deployment. The project has its own source tree, service names, state directories and firewall chains.

For a registry-backed TrueNAS install, use the [TrueNAS YAML and first-run instructions](docs/truenas.md).

## Start the NAS Core in a Linux lab

Use a Linux Docker host with Compose, kernel WireGuard support, IPv4 networking and the iptables backend used by the host. The target appliance is TrueNAS **SCALE**, including 25.04. TrueNAS CORE on FreeBSD is outside the implementation target. An isolated VM with Docker makes a suitable first installation.

From the extracted project directory, build the image, create the administrator password, and start the application.

```sh
docker build -t portman-unified:review .
sudo touch /run/xtables.lock
docker compose run --rm --no-deps core core password
docker compose up -d
docker compose ps
docker compose logs --tail=40 network discovery engine-gate core
```

The helper uses the same xtables lock as host firewall tools. On an appliance where the lock file disappears at boot, arrange for the file to exist before the app starts. A root-owned regular file is required. Compose refuses to create a directory at that path. Persistent named volumes hold both configuration stores. Use the same Compose project name during updates. With a prebuilt image, set `PORTMAN_IMAGE` to the reviewed immutable tag or digest in the Compose environment. The manifest can also be used with a TrueNAS custom Compose application once the image and lock file are available.

The default UI listens on the NAS loopback address at port 8780. Open it from your workstation through the encrypted connection below. Replace the example SSH target with your NAS login.

```sh
ssh -N -L 8780:127.0.0.1:8780 user@nas-host
```

Open [NAS Core](http://localhost:8780). For an existing local HTTPS reverse proxy, set `PORTMAN_ORIGIN` to its exact external origin and forward the original Host header. The proxy must be the only route to the HTTP backend. Prefer loopback or an SSH tunnel. If a different namespace must reach the backend, bind a specific management address with `PORTMAN_BIND` and restrict access to that proxy at the firewall. Do not expose the HTTP listener directly on an untrusted network.

## Install the VPS Agent in a Linux lab

Copy this project to a Debian or Ubuntu VPS with systemd, Python 3.10 or newer and kernel WireGuard support. From the extracted directory run the installer. It installs missing network tools, creates the dedicated service account and prompts for the initial administrator password.

```sh
sudo sh agent/install.sh
systemctl status portman-unified-net portman-unified-agent
```

Open the VPS UI from your workstation. The Agent browser service accepts loopback connections.

```sh
ssh -N -L 8781:127.0.0.1:8781 user@vps-host
```

Open [VPS Agent](http://localhost:8781). The **Terminal** page offers a fixed list of read-only diagnostics. Use your existing SSH access for native system administration.

## Connect the two hosts

1. Open **Connections** on the NAS and **Pairing** on the VPS. Each helper generates its own WireGuard key. Copy each public key into the other host.
2. Choose a new interface name, an unused UDP listen port on each machine, and two unused private tunnel IPv4 addresses. The NAS local address is the VPS peer address and vice versa. Supply the VPS WAN interface and enter the VPS public endpoint with its UDP port on the NAS. On a VPS behind provider NAT, enter its externally assigned IPv4 address as the public IP override.
3. Permit the chosen VPS WireGuard UDP port at the provider and host firewalls. Save both configurations. **Latest handshake** confirms that the WireGuard peers exchanged packets. **Peer route** shows the interface Linux will use.
4. On the VPS generate a single-use pairing code. Enter it on the NAS within five minutes. A successful check displays the authenticated Agent version. A new successful pairing rotates the previous credential. **Revoke Core access** immediately invalidates it.
5. Before applying forwarding or Steam rules, check `sysctl net.ipv4.ip_forward` on each router involved. The helper requires forwarding to be enabled for these operations. On a dedicated Debian lab router, enable it intentionally with `sudo sysctl -w net.ipv4.ip_forward=1`, then use an appropriate persistent sysctl setting for that host. Changing this setting affects the entire routing namespace. On TrueNAS use the appliance's supported persistent configuration.

A working legacy WireGuard interface can run alongside Portman. **Existing tunnel inspection** reads public settings and peer routes. New interface names, keys, addresses and ports allow staged migration. Test an unused public test port before moving any existing forwarding. Existing DNAT mappings must be transferred individually after review. There is no automatic in-place import or takeover.

## Everyday use

| Page | What it does |
|---|---|
| Overview | VPS public IPv4 and copy button, service and forwarding counts, current tunnel health and group summaries. Unavailable counts use a dash. |
| Discoveries | Docker startup inventory, lifecycle events, periodic reconciliation, bind addresses, host/internal ports and TCP/UDP. Watch or ignore a port. **Forward** prefills a published host mapping reachable on the NAS tunnel address. |
| Groups | Manage non-overlapping ranges and a catch-all group. Mark and unmark individual ports. Each occupied port lists its sources. |
| Port forwarding | Create a custom DNAT rule or edit a populated rule. Enable, disable and delete independently. A domain here is an association. DNS provisioning has its own page. |
| Connections | Public key exchange, endpoint, tunnel addresses, handshake, byte counters, peer route and Agent authentication. |
| Firewall | Ordered source/port/protocol policies for traffic addressed to the VPS on its WAN interface. Forwarding exceptions are generated from enabled DNAT rules. |
| Cloudflare | Separate password and authenticator gate, DNS-only A/Minecraft SRV records, optional forwarding, saved entries, independent deletion and remotely managed HTTP tunnel applications. |
| Settings | Steam source policy, enable or disable Cloudflare, local configuration backups and local network rollback. |
| Logs | Timestamped administrative changes and rejected operations on Core. The Agent also writes its own local audit database. |

### Steam routing

Use a **dedicated game subnet** reachable through the NAS. Enter it in Settings, specify the managed NAS WireGuard interface and select an unused numeric routing table above 255. Portman reserves rule priority 21987 for its source rule and refuses existing table or priority conflicts. The NAS installs a default route in that separate table. Its main default route stays available to other sources. The VPS permits the subnet through the WireGuard peer and masquerades outbound game traffic on the WAN.

The Steam checkbox on a forwarding rule is a label. Enabling source routing changes egress for every address in the chosen subnet. Portman checks for overlap with NAS uplink networks. A multi-homed deployment still needs an operator who can identify the game subnet.

### Cloudflare setup

Open Cloudflare, save the displayed TOTP secret in an authenticator, and confirm the current code with a separate password. Enter a scoped API token, Zone ID and full zone name. DNS listing and provisioning need zone DNS read/write for that zone. Published applications additionally need the account and tunnel UUID and permission to read and update that remotely managed tunnel's configuration. The running connector and its terminal catch-all rule must already exist.

Use **Create DNS entry** for a DNS-only VPS address or Java SRV record. The optional UDP and Geyser fields create UDP SRV records. Client discovery of SRV records varies by game and client. Use **Add application** for an HTTP(S) origin through a proxied tunnel. Portman records each confirmed resource and reports partial operations. Inspect the saved entry after a provider error. Resource IDs, creation markers, shared references and current values govern cleanup.

## Updates, backup and recovery

- Before upgrading, use **Back up configuration** on each host. The web data directory gets a private SQLite backup. The network directory gets a separate private ZIP containing key material and network configuration. Copy these backups to protected storage. Their contents grant administrative access.
- To update the NAS, build or pull the reviewed image under a new immutable tag, set `PORTMAN_IMAGE`, then run `docker compose up -d`. To revert binaries, select the previous compatible tag and run the same command. Volume names must stay stable. Avoid `docker compose down -v`, which deletes data.
- To update the Agent, run the installer from the new release. It snapshots the web database, switches the release symlink and checks both the Unix networking service and web listener. A failed update attempts to reactivate the previous release. The prior path is recorded in `/opt/portman-unified/previous-release`.
- Use **Roll back last local network change** on the affected machine for a bad network edit. A two-host Steam change has a separate recovery journal. Core retries when the Agent becomes reachable. If either side has newer edits, Settings lets you inspect both values and explicitly accept their current state.
- For offline restore and credential recovery, see [Architecture and recovery](docs/architecture.md).

## Verify and package

```sh
python3 -m unittest discover -s tests -v
node --check shared/static/ui.js
npm --prefix tests install --ignore-scripts
npm --prefix tests test
docker compose config --quiet
sh tools/linux-review.sh
python3 tools/package.py
```

The Linux review runner builds a local test image and uses nested network namespaces, a synthetic WAN, two real WireGuard peers and real TCP/UDP sockets. It has no host networking or Docker socket mount. It requires a Linux engine that permits network and mount namespaces. Pushes to main test and publish amd64 and arm64 images to GHCR. A manual workflow can build without publishing. The publishing job verifies the registry manifest, pulls the amd64 image, and attaches a digest-pinned TrueNAS manifest.
