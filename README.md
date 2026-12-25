# Cloudflare address-list sync

Maintains RouterOS IPv4 and IPv6 address lists from Cloudflare’s published ranges.

## Requirements

- RouterOS 7.22+
- DNS resolution and trusted HTTPS certificates

## Installation

```routeros
/tool fetch url="https://raw.githubusercontent.com/baragoon/ros-cloudflare-sync/main/cloudflare-sync.rsc" check-certificate=yes dst-path=cloudflare-sync.rsc
/system script add name=cloudflare-sync policy=ftp,read,write,test source=[/file get [find name="cloudflare-sync.rsc"] contents]
/system script run cloudflare-sync
```

## Behavior

- Validates both feeds before updating the `cloudflare` address lists.
- Manages entries tagged `cf-auto` and preserves untagged entries.
- Creates a daily scheduler for 03:00 router time if one named `cloudflare-sync` does not already exist.
- Logs activity and errors under `cloudflare-sync`.

The script validates CIDR syntax but does not independently verify ASN ownership.
