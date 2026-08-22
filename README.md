# HomeVPN Manager — Quick LAN Edition

Small LAN-only web UI for provisioning peers from the existing LinuxServer.io WireGuard container.

## Features

- Create WireGuard peers by adding their names to `WIREGUARD_PEERS`
- Show QR code and downloadable `.conf` / QR PNG
- Detect peer status from `wg show wg0 dump`
- Correlate peers by their VPN `AllowedIPs` address (not the server public key)
- Show last handshake and RX/TX traffic
- Refresh status every 15 seconds
- Revoke peers: immediately remove the peer from the live WireGuard interface, persistent `wg0.conf`, and `WIREGUARD_PEERS`; delete the peer private-key/QR files

A peer is considered **Connected** when its latest WireGuard handshake is within 180 seconds. Override with `WIREGUARD_ONLINE_SECONDS` if desired.

## Install

Add the service in `docker-compose-service.yml` to your existing compose file, then run:

```bash
docker compose up -d --build homevpn-manager
```

Open:

```text
http://<raspberry-pi-lan-ip>:8081
```

Keep this service LAN-only. Do not expose port 8081 to the Internet; the container has access to the Docker socket and WireGuard configuration.
