# TrueNAS SCALE installation

Use Apps → Discover Apps → ⋮ → Install via YAML on TrueNAS SCALE 25.04. Set the application name to `portman-unified`.

The `portman-truenas` artifact on each successful publishing workflow contains YAML pinned to the verified multi-platform image digest. The repository copy, `portman-truenas.yaml`, follows the `main` image tag. All four services use the same image.

Before the first installation, use the TrueNAS host shell to create the shared lock file and set an administrator password. Use an account with permission to run Docker. For private images, configure GHCR pull credentials on TrueNAS with a GitHub username and a classic token with `read:packages` access. Keep credentials out of the manifest. Use the same image reference as the YAML for the bootstrap command.

```sh
sudo touch /run/xtables.lock
sudo docker run --rm -it --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 65532:65532 \
  -v portman-unified-core-data:/var/lib/portman \
  ghcr.io/boony-moony/portman-unified:main core password
```

If the host does not create the regular xtables lock file at boot, ensure it exists before Apps starts. The deliberately external database volume lets the initial password and later app updates use the same database. Returning installations should reuse those credentials.

Paste the YAML, save the app, then open an SSH tunnel from the workstation:

```sh
ssh -N -L 8780:127.0.0.1:8780 YOUR_NAS_USER@YOUR_NAS_HOST
```

Open http://localhost:8780 on that workstation. The VPS Agent has a separate native installer under `agent/install.sh`. For persistent storage, upgrades, or a reverse proxy with HTTPS, see the main README.
