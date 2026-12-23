# Wi-Fi Defense Lab

An authorized, defensive Wi-Fi security toolkit for networks you own or are
explicitly permitted to assess.

This project only reads local network information and produces configuration
guidance. It does not crack passwords, capture authentication handshakes,
deauthenticate devices, spoof access points, or probe unauthorized networks.

## Features

- Detect the active Linux Wi-Fi interface and SSID.
- Inspect whether the active network advertises WPA2 or WPA3 security.
- Identify high-level risks such as open, WEP, and WPA (TKIP) networks.
- Generate a JSON audit report with remediation recommendations.
- Run entirely without third-party Python dependencies.

## Requirements

- Linux
- Python 3.10+
- NetworkManager's `nmcli` for active Wi-Fi discovery

If `nmcli` is unavailable, the tool can read a JSON fixture so it is useful in
CI and offline environments.

## Usage

```bash
cd wifi-defense-lab
python3 -m wifi_defense_lab audit
python3 -m wifi_defense_lab audit --format json
python3 -m wifi_defense_lab audit --fixture examples/sample.json
```

Example output:

```text
Interface: wlp2s0
SSID: Authorized-Lab
Security: WPA3
Result: PASS
```

## Authoritative checks

Use the report as a starting point, then verify these settings in the router or
network controller:

- Use WPA2-AES or WPA3-Personal/Enterprise.
- Disable WEP and WPA/TKIP.
- Disable WPS (especially PIN-based WPS).
- Use a unique, strong passphrase and rotate default credentials.
- Keep router firmware updated.
- Disable insecure legacy protocols and guest-network isolation bypasses.
- Separate IoT and guest devices from sensitive systems.
- Prefer 802.1X enterprise authentication for managed environments.

## Testing

```bash
python3 -m unittest discover -s tests -v
```
