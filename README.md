# maid-node

RAM-only WireGuard VPN exit daemon for Elektrine Maid, with AMD SEV-SNP
attestation, SSE peer sync, and an optional in-tunnel DNS relay.

## Layout

- `src/main.rs`: Startup, credential loading, SSE wake loop, reconciliation, and shutdown.
- `src/config.rs`: Env config, credential parsing, symlink checks, and registration key scrubbing.
- `src/keys.rs`: Ephemeral X25519 WireGuard and Ed25519 attestation keys (zeroized in memory).
- `src/hardening.rs`: `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, `mlockall`, `tmpfs` checks, `swapoff -a`, and volatile journald checks.
- `src/attestation.rs`: `maid-ram-attest-v1` signing, `/proc/self/exe` SHA-256 hashing, and `/dev/sev-guest` `SNP_GET_REPORT`.
- `src/wireguard.rs`: `wg(8)` interface and peer sync, `memfd_create` key handoff, `/32`/`/128` `AllowedIPs`, and `iptables`/`ip6tables` isolation rules.
- `src/client.rs`: HTTPS-only API client with bounded reads and public IP validation.
- `src/dns_relay.rs`: Optional UDP/TCP DNS relay bound to the WireGuard interface.

## Build and test

```sh
cargo test --locked
cargo clippy --all-targets -- -D warnings
python3 -m unittest discover -s scripts -p 'test_*.py'
```

## Reproducing release binaries

`Dockerfile` uses digest-pinned base images, `--locked`, fat LTO, a single
codegen unit, `SOURCE_DATE_EPOCH=0`, and path prefix remapping so local builds
match the `agent_sha256` published at `/transparency`. Use `export`
(`FROM scratch`) for just `/usr/local/bin/maid-node`, or `runtime` for a
runnable image with `wireguard-tools`, `iproute2`, `iptables`, `procps`, and
`ca-certificates`:

```sh
docker build --target export -o type=local,dest=out .
docker build --target runtime -t maid-node:repro .
docker run --rm --entrypoint sha256sum maid-node:repro /usr/local/bin/maid-node
```

### Verifying AMD SEV-SNP attestation

1. Fetch `https://elektrine.com/api/maid/attestations` and pick a node.
2. Compare `agent_sha256` against `/usr/local/bin/maid-node` built from the matching `maid-node-<tree>` tag.
3. Base64-decode `sev_snp_report` (1184 bytes), check `POLICY.DEBUG == 0`,
   `POLICY.MIGRATE_MA == 0`, `VMPL == 0`, `FLAGS.SIGNING_KEY == 0` (VCEK), TCB
   floors, and
   `REPORT_DATA == SHA-512("maid-sev-snp-v2\0" || wg_public_key || "\0" || attestation_pubkey || "\0" || agent_sha256)`
   (bytes `0x50..0x90`), and verify the signature and VCEK OIDs against AMD's
   `ARK -> ASK -> VCEK` chain (`-no-CApath -no-CAstore`).

Or run `python3 scripts/verify_attestations.py` (supports
`--expected-measurement <96-hex>`, `--witness-quorum 2`, and
`--require-report-data-v2`) to check KT checkpoints, RFC 6962 proofs, and live
AMD SEV-SNP reports against `kdsintf.amd.com`.

## Configuration

Configured through environment variables (usually `/etc/elektrine-maid-agent.env`):

- `CONTROL_PLANE_URL` (required): Elektrine HTTPS base URL (without `/api`).
- `MAID_FLEET_REGISTRATION_KEY`: One-time registration secret (removed from `MAID_ENV_FILE` after registration).
- `CREDENTIALS_FILE`: Optional `SERVER_ID` + `API_KEY` file for key rotation across reboots under `RAM_ONLY=1`.
- `NODE_NAME`, `NODE_LOCATION`, `NODE_COUNTRY_CODE`, `NODE_CITY`, `PUBLIC_IP`, `ENDPOINT_HOST`, `ENDPOINT_PORT` (`51820`): Node identity and WireGuard endpoint.
- `WG_INTERFACE` (`wg0`), `LISTEN_PORT` (`ENDPOINT_PORT`), `EGRESS_INTERFACE`, `EGRESS_INTERFACE6`, `MANAGE_INTERFACE` (`1`), `MAID_WG_IPV6_SUPERNET` (`fd42:4d41:6964::/48`): Interface and routing.
- `RAM_ONLY` (`0`), `STATE_DIR` (`/run/elektrine-maid` when `RAM_ONLY=1`, else `/var/lib/elektrine-maid`), `ATTEST_INTERVAL` (`300`): RAM-only mode and attestation cadence.
- `POLL_INTERVAL` (`15`), `ENABLE_SSE_PUSH` (`1`), `SSE_STREAM_MAX_TIME` (`1800`), `ACTIVE_WINDOW` (`180`), `MAID_IDLE_SCRUB_THRESHOLD_SECS`, `MAID_NODE_MODE`, `MAID_PQ_PSK_ENABLED`, `MAID_PQ_PSK_PORT` (`51821`), `MAID_AGENT_MAX_USERS` (`100`), `DNS_FILTERING_RELAY` (`0`), `MAID_SEND_PEER_DNS_HEADER`, `MAID_WG_ALLOW_TCP_PORTS` (comma-separated extra TCP ports on the WireGuard gateway IP, e.g. `1025,1143,8080,8081` for `mail_bridge`), `MAID_ENV_FILE` (`/etc/elektrine-maid-agent.env`): Peer sync, node mode, PQ PSK, idle peer scrubbing, user cap, tunnel allowlist, and DNS relay.

## Source

`https://github.com/elektrine-hq/maid-node`

## License

Apache-2.0. See [LICENSE](LICENSE).
