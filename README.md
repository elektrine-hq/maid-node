# maid-node

RAM-only WireGuard VPN exit node daemon for Elektrine Maid with AMD SEV-SNP attestation, SSE peer sync, and an optional in-tunnel DNS relay.

## Layout

- `src/main.rs`: Startup, credential loading, SSE wake loop, periodic reconciliation, and graceful shutdown.
- `src/config.rs`: Environment configuration, credential file parsing, symlink checks, and bootstrap key scrubbing.
- `src/keys.rs`: Ephemeral X25519 WireGuard and Ed25519 attestation key generation (zeroized in memory).
- `src/hardening.rs`: `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `mlockall` (fail-closed under `RAM_ONLY=1`), `statfs`/`fstatfs` tmpfs/ramfs checks, `swapoff -a`, and systemd drop-in-aware volatile journald checks.
- `src/attestation.rs`: `maid-ram-attest-v1` canonical signing (including `mlockall_active`, `rlimit_core_zero`, and `sev_snp_report_data_version: 2`), fail-closed `/proc/self/exe` SHA-256 hashing, and `/dev/sev-guest` `SNP_GET_REPORT` ioctl.
- `src/wireguard.rs`: `wg(8)` interface/peer management, `MFD_CLOEXEC` `memfd_create` secret handoff with zero+truncate cleanup, strict `/32`/`/128` subnet-scoped `AllowedIPs`, and fail-closed `iptables`/`ip6tables` (`-w 5`) isolation before interface bring-up.
- `src/client.rs`: HTTPS-only control-plane client with bounded streaming reads and global-unicast public IP validation.
- `src/dns_relay.rs`: Optional UDP/TCP DNS relay bound to the WireGuard gateway with pre-bind `SO_BINDTODEVICE`, subnet filtering, query header validation, per-peer rate/connection limits, and read/write/lifetime deadlines.

## Build and Test

```sh
cargo test --locked
cargo clippy --all-targets -- -D warnings
python3 -m unittest discover -s scripts -p 'test_*.py'
```

## Reproducing Release Binaries

`Dockerfile` uses digest-pinned base images, `--locked`, fat LTO, a single codegen unit, `SOURCE_DATE_EPOCH=0`, and path prefix remapping so builds can be checked against live node attestations (`agent_sha256` at `/transparency`). Use the `export` (`FROM scratch`) stage to extract only `/usr/local/bin/maid-node`, or the `runtime` stage for a runnable image with `wireguard-tools`, `iproute2`, `iptables`, `procps`, and `ca-certificates`:

```sh
docker build --target export -o type=local,dest=out .
docker build --target runtime -t maid-node:repro .
docker run --rm --entrypoint sha256sum maid-node:repro /usr/local/bin/maid-node
```

### Verifying AMD SEV-SNP Attestation

1. Fetch `https://elektrine.com/api/maid/attestations` and pick a node entry.
2. Compare `agent_sha256` against `/usr/local/bin/maid-node` built from the matching `maid-node-<tree>` tag.
3. Base64-decode `sev_snp_report` (1184 bytes), check `POLICY.DEBUG == 0`, `POLICY.MIGRATE_MA == 0`, `VMPL == 0`, `FLAGS.SIGNING_KEY == 0` (VCEK), minimum TCB SPL floors, and `REPORT_DATA == SHA-512("maid-sev-snp-v2\0" || wg_public_key || "\0" || attestation_pubkey || "\0" || agent_sha256)` (bytes `0x50..0x90`), and verify the ECDSA P-384 SHA-384 signature plus AMD VCEK X.509 OIDs (`hwID`, `blSPL`, `teeSPL`, `snpSPL`, `ucodeSPL`) against AMD's pinned `ARK -> ASK -> VCEK` chain (`-no-CApath -no-CAstore`).

Or run `python3 scripts/verify_attestations.py` (optionally with `--expected-measurement <96-hex>`, `--witness-quorum 2`, or `--require-report-data-v2`) to cryptographically verify C2SP KT checkpoints, RFC 6962 consistency/inclusion proofs, `manifest_json` field bindings, and live AMD SEV-SNP reports directly against `kdsintf.amd.com` (requires Python 3 and `openssl`).

## Configuration

Configured via environment variables (typically `/etc/elektrine-maid-agent.env`):

- `CONTROL_PLANE_URL` (required): Control-plane `https://` base URL (without `/api`).
- `MAID_FLEET_REGISTRATION_KEY`: One-time fleet bootstrap secret (scrubbed from `MAID_ENV_FILE` after registration).
- `CREDENTIALS_FILE`: Optional read-only `SERVER_ID` + `API_KEY` file for reboot key rotation under `RAM_ONLY=1`.
- `NODE_NAME`, `NODE_LOCATION`, `NODE_COUNTRY_CODE`, `NODE_CITY`, `PUBLIC_IP`, `ENDPOINT_HOST`, `ENDPOINT_PORT` (`51820`): Node identity and WireGuard endpoint settings.
- `WG_INTERFACE` (`wg0`), `LISTEN_PORT` (`ENDPOINT_PORT`), `EGRESS_INTERFACE`, `EGRESS_INTERFACE6`, `MANAGE_INTERFACE` (`1`), `MAID_WG_IPV6_SUPERNET` (`fd42:4d41:6964::/48`): Interface and egress routing.
- `RAM_ONLY` (`0`), `STATE_DIR` (`/run/elektrine-maid` when `RAM_ONLY=1`, else `/var/lib/elektrine-maid`), `ATTEST_INTERVAL` (`300`): RAM-only mode and attestation interval.
- `POLL_INTERVAL` (`15`), `ENABLE_SSE_PUSH` (`1`), `SSE_STREAM_MAX_TIME` (`1800`), `ACTIVE_WINDOW` (`180`), `MAID_PQ_PSK_PORT` (`51821`), `MAID_AGENT_MAX_USERS` (`100`), `DNS_FILTERING_RELAY` (`0`), `MAID_ENV_FILE` (`/etc/elektrine-maid-agent.env`): Peer sync, PQ PSK port, load cap, and DNS relay.

## Source

`https://github.com/elektrine-hq/maid-node`

## License

Apache-2.0. See [LICENSE](LICENSE).
