#!/usr/bin/env python3
"""
Standalone verifier for Elektrine's Key Transparency attestation log and
AMD SEV-SNP hardware reports. Uses only Python 3 stdlib and the `openssl` CLI.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ARK_FINGERPRINTS = {
    "Milan": "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
    "Genoa": "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",
    "Turin": "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a",
}

# Minimum patched TCB SPL floors per AMD generation (CVE-2024-56161 / AMD-SB-3019).
MIN_TCB_SPL_FLOORS = {
    "Milan": {"bl_spl": 4, "tee_spl": 0, "snp_spl": 24, "ucode_spl": 213},
    "Genoa": {"bl_spl": 10, "tee_spl": 0, "snp_spl": 24, "ucode_spl": 84},
    "Turin": {"fmc_spl": 0, "bl_spl": 4, "tee_spl": 0, "snp_spl": 4, "ucode_spl": 16},
}

# AMD VCEK custom X.509 extension OIDs (1.3.6.1.4.1.3704.1.*)
OID_BL_SPL = "1.3.6.1.4.1.3704.1.3.1"
OID_TEE_SPL = "1.3.6.1.4.1.3704.1.3.2"
OID_SNP_SPL = "1.3.6.1.4.1.3704.1.3.3"
OID_UCODE_SPL = "1.3.6.1.4.1.3704.1.3.8"
OID_FMC_SPL = "1.3.6.1.4.1.3704.1.3.9"
OID_HWID = "1.3.6.1.4.1.3704.1.4"

# Pinned Elektrine KT log & witness keys (from apps/elektrine/priv/security/signing_keys.json)
DEFAULT_KT_ORIGIN = "elektrine.com/kt/v1"
DEFAULT_KT_PUBKEY_B64 = "vmrV/+F76kPT0WSuknBzqRHecQbN0al4+FafqKfc+74="
DEFAULT_KT_WITNESSES = {
    "witness-bg.elektrine.com": "8yHeMPDFaJuHXJynIKhPToB8LfWyFm5TvEfU23HulwA=",
    "witness-ns2.elektrine.com": "bmgkxtNr2lNmgqpbZRl4KKjAbw2R0p17LG9p3C/xbhg=",
}

ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

KDS_BASE_URL = "https://kdsintf.amd.com/vcek/v1"
SEV_REPORT_BYTES = 1184
SEV_SIGNED_BODY_BYTES = 672
SIG_ALGO_ECDSA_P384_SHA384 = 1
MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
MEASUREMENT_HEX_RE = re.compile(r"^[0-9a-f]{96}$")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"HTTP redirect ({code}) refused for {req.full_url}")


_HTTP_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def validate_fetch_url(url: str, allow_insecure_http: bool = False) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https":
        if not parsed.hostname:
            raise ValueError(f"URL missing host: {url!r}")
        return
    if parsed.scheme == "http" and allow_insecure_http:
        if parsed.hostname not in LOOPBACK_HOSTS:
            raise ValueError(
                f"--allow-insecure-http is restricted to loopback hosts, got {parsed.hostname!r}"
            )
        return
    raise ValueError(f"refusing non-HTTPS URL: {url!r}")


def fetch_bytes(
    url: str,
    *,
    allow_insecure_http: bool = False,
    max_bytes: int = MAX_HTTP_BODY_BYTES,
    max_retries: int = 3,
) -> bytes:
    validate_fetch_url(url, allow_insecure_http=allow_insecure_http)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "maid-node-verify/2.0"},
    )
    attempt = 0
    while True:
        try:
            with _HTTP_OPENER.open(req, timeout=20) as resp:
                cl_header = resp.headers.get("Content-Length")
                if cl_header is not None:
                    try:
                        content_length = int(cl_header.strip())
                    except ValueError as exc:
                        raise ValueError(f"invalid Content-Length header from {url}") from exc
                    if content_length < 0 or content_length > max_bytes:
                        raise ValueError(
                            f"response Content-Length {content_length} exceeds limit of {max_bytes} bytes"
                        )
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(min(65536, max_bytes - total + 1))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(
                            f"response body from {url} exceeds limit of {max_bytes} bytes"
                        )
                    chunks.append(chunk)
                return b"".join(chunks)
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 503) and attempt < max_retries:
                retry_after_raw = exc.headers.get("Retry-After") if exc.headers else None
                delay = min(10.0, 2.0 ** (attempt + 1))
                if retry_after_raw:
                    try:
                        delay = min(10.0, max(1.0, float(retry_after_raw.strip())))
                    except ValueError:
                        pass
                time.sleep(delay)
                attempt += 1
                continue
            raise


def fetch_json(
    url: str,
    *,
    allow_insecure_http: bool = False,
    max_bytes: int = MAX_HTTP_BODY_BYTES,
) -> dict:
    data = fetch_bytes(url, allow_insecure_http=allow_insecure_http, max_bytes=max_bytes)
    parsed = json.loads(data.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object from {url}")
    return parsed


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def kt_leaf_hash(leaf: bytes) -> bytes:
    return sha256(b"\x00" + leaf)


def kt_node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def verify_inclusion_proof(
    leaf: bytes, index: int, size: int, path_b64: list[str], expected_root: bytes
) -> None:
    if size <= 0 or index < 0 or index >= size:
        raise ValueError(f"invalid index={index} for size={size}")

    fn = index
    sn = size - 1
    current = kt_leaf_hash(leaf)

    for sibling_b64 in path_b64:
        if sn == 0:
            raise ValueError("inclusion path is longer than tree height")
        sibling = base64.b64decode(sibling_b64)
        if len(sibling) != 32:
            raise ValueError("invalid proof sibling hash length")
        if (fn & 1) == 1 or fn == sn:
            current = kt_node_hash(sibling, current)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            current = kt_node_hash(current, sibling)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        raise ValueError("inclusion path ended early")
    if not hmac.compare_digest(current, expected_root):
        raise ValueError(
            f"merkle root mismatch: got {base64.b64encode(current).decode()}, "
            f"expected {base64.b64encode(expected_root).decode()}"
        )


def verify_consistency_proof(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof_b64_list: list[str],
) -> None:
    if old_size < 0 or new_size < 0 or old_size > new_size:
        raise ValueError(f"invalid consistency range {old_size}..{new_size}")
    if len(old_root) != 32 or len(new_root) != 32:
        raise ValueError("invalid Merkle root length")

    proof: list[bytes] = []
    for item in proof_b64_list:
        h = base64.b64decode(item)
        if len(h) != 32:
            raise ValueError("invalid consistency proof hash length")
        proof.append(h)

    empty_root = sha256(b"")
    if old_size == 0:
        if proof:
            raise ValueError("non-empty consistency proof for old_size=0")
        if not hmac.compare_digest(old_root, empty_root):
            raise ValueError("old_root does not match empty tree hash for old_size=0")
        if new_size == 0 and not hmac.compare_digest(new_root, empty_root):
            raise ValueError("new_root does not match empty tree hash for new_size=0")
        return

    if old_size == new_size:
        if proof:
            raise ValueError("non-empty consistency proof for equal tree sizes")
        if not hmac.compare_digest(old_root, new_root):
            raise ValueError("root mismatch for equal tree sizes")
        return

    if not proof:
        raise ValueError("empty consistency proof for growing tree")

    if (old_size & (old_size - 1)) == 0:
        path = [old_root, *proof]
    else:
        path = list(proof)

    fn = old_size - 1
    sn = new_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = path[0]
    sr = path[0]
    for c in path[1:]:
        if sn == 0:
            raise ValueError("consistency proof is longer than tree height")
        if (fn & 1) == 1 or fn == sn:
            fr = kt_node_hash(c, fr)
            sr = kt_node_hash(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = kt_node_hash(sr, c)
        fn >>= 1
        sn >>= 1

    if sn != 0:
        raise ValueError("consistency proof ended early")
    if not hmac.compare_digest(fr, old_root):
        raise ValueError("consistency proof old_root mismatch")
    if not hmac.compare_digest(sr, new_root):
        raise ValueError("consistency proof new_root mismatch")


def decode_ed25519_pubkey(raw_b64: str) -> bytes:
    raw = base64.b64decode(raw_b64.strip())
    if len(raw) == 32:
        return raw
    if len(raw) == 33 and raw[0] in (0x01, 0x04):
        return raw[1:]
    raise ValueError(f"invalid Ed25519 public key length ({len(raw)} bytes)")


def verify_ed25519_signature(pubkey32: bytes, message: bytes, sig64: bytes) -> bool:
    if len(pubkey32) != 32 or len(sig64) != 64:
        return False
    spki_der = ED25519_SPKI_PREFIX + pubkey32
    with tempfile.TemporaryDirectory(prefix="maid-ed25519-") as tmp:
        pub_path = os.path.join(tmp, "pub.der")
        msg_path = os.path.join(tmp, "msg.bin")
        sig_path = os.path.join(tmp, "sig.bin")
        with open(pub_path, "wb") as f:
            f.write(spki_der)
        with open(msg_path, "wb") as f:
            f.write(message)
        with open(sig_path, "wb") as f:
            f.write(sig64)
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                pub_path,
                "-rawin",
                "-in",
                msg_path,
                "-sigfile",
                sig_path,
            ],
            capture_output=True,
            check=False,
        )
        return proc.returncode == 0


def c2sp_key_ids(name: str, pubkey32: bytes) -> tuple[bytes, bytes]:
    name_b = name.encode("utf-8")
    kid_cosig = sha256(name_b + b"\n\x04" + pubkey32)[:4]
    kid_note = sha256(name_b + b"\n\x01" + pubkey32)[:4]
    return (kid_cosig, kid_note)


def parse_checkpoint(note_text: str) -> dict:
    if "\r" in note_text:
        raise ValueError("checkpoint note contains CR characters")
    parts = note_text.split("\n\n", 1)
    if len(parts) != 2:
        raise ValueError("malformed checkpoint note (missing signature block)")
    body_part, sig_block = parts
    header_lines = body_part.split("\n")
    if len(header_lines) < 3:
        raise ValueError("malformed checkpoint note header")
    origin = header_lines[0]
    size_str = header_lines[1]
    root_b64 = header_lines[2]
    if not origin or not root_b64:
        raise ValueError("malformed checkpoint origin or root")
    if not re.fullmatch(r"0|[1-9][0-9]*", size_str):
        raise ValueError(f"non-canonical checkpoint tree size: {size_str!r}")
    size = int(size_str)
    root_bytes = base64.b64decode(root_b64)
    if len(root_bytes) != 32:
        raise ValueError("checkpoint root hash is not 32 bytes")

    body_signed = (body_part + "\n").encode("utf-8")
    signatures: list[dict] = []
    for raw_line in sig_block.split("\n"):
        if not raw_line:
            continue
        if raw_line.startswith("\u2014 "):
            rest = raw_line[2:]
        else:
            raise ValueError(f"malformed C2SP signature line: {raw_line!r}")
        tokens = rest.split(" ")
        if len(tokens) != 2 or not tokens[0] or not tokens[1]:
            raise ValueError(f"malformed C2SP signature tokens: {raw_line!r}")
        signer_name, sig_b64 = tokens
        sig_raw = base64.b64decode(sig_b64)
        if len(sig_raw) == 68:
            signatures.append(
                {
                    "name": signer_name,
                    "key_id": sig_raw[:4],
                    "timestamp": None,
                    "signature": sig_raw[4:],
                }
            )
        elif len(sig_raw) == 76:
            ts = struct.unpack_from(">Q", sig_raw, 4)[0]
            signatures.append(
                {
                    "name": signer_name,
                    "key_id": sig_raw[:4],
                    "timestamp": ts,
                    "signature": sig_raw[12:],
                }
            )
        else:
            raise ValueError(f"unexpected C2SP signature payload length ({len(sig_raw)} bytes)")

    return {
        "origin": origin,
        "size": size,
        "root_b64": root_b64,
        "root_bytes": root_bytes,
        "body_bytes": body_signed,
        "signatures": signatures,
        "signers": [s["name"] for s in signatures],
    }


def verify_checkpoint_signatures(
    checkpoint: dict,
    expected_origin: str,
    log_pubkey32: bytes,
    witness_pubkeys: dict[str, bytes] | None = None,
    witness_quorum: int = 0,
) -> list[str]:
    if checkpoint["origin"] != expected_origin:
        raise ValueError(
            f"checkpoint origin {checkpoint['origin']!r} != expected {expected_origin!r}"
        )

    valid_log_kids = c2sp_key_ids(expected_origin, log_pubkey32)
    log_verified = False
    for sig in checkpoint["signatures"]:
        if sig["name"] == expected_origin and sig["key_id"] in valid_log_kids:
            if sig["timestamp"] is not None:
                continue
            if verify_ed25519_signature(log_pubkey32, checkpoint["body_bytes"], sig["signature"]):
                log_verified = True
                break
    if not log_verified:
        raise ValueError(
            f"checkpoint missing valid Ed25519 signature from pinned log key ({expected_origin})"
        )

    verified_witnesses: list[str] = []
    if witness_pubkeys:
        now_sec = int(time.time())
        max_future_drift = 86_400
        max_past_age = 365 * 86_400
        seen_names: set[str] = set()
        seen_keys: set[bytes] = set()
        for sig in checkpoint["signatures"]:
            name = sig["name"]
            if name in seen_names or name not in witness_pubkeys:
                continue
            wpk = witness_pubkeys[name]
            if wpk in seen_keys:
                continue
            if sig["key_id"] not in c2sp_key_ids(name, wpk):
                continue
            if sig["timestamp"] is None:
                # Reject timestamp-less witness cosignatures to enforce freshness
                # and C2SP cosignature/v1 separation.
                continue
            ts = sig["timestamp"]
            if ts > now_sec + max_future_drift or ts < now_sec - max_past_age:
                continue
            cosig_msg = (
                f"cosignature/v1\ntime {ts}\n".encode("utf-8") + checkpoint["body_bytes"]
            )
            legacy_msg = checkpoint["body_bytes"] + struct.pack(">Q", ts)
            ok = verify_ed25519_signature(wpk, cosig_msg, sig["signature"]) or (
                verify_ed25519_signature(wpk, legacy_msg, sig["signature"])
            )
            if ok:
                seen_names.add(name)
                seen_keys.add(wpk)
                verified_witnesses.append(name)

    if len(verified_witnesses) < witness_quorum:
        raise ValueError(
            f"checkpoint witness quorum not met ({len(verified_witnesses)} < {witness_quorum})"
        )
    return verified_witnesses


def verify_leaf_bytes(leaf: bytes, address: str, manifest_sha256: bytes) -> None:
    if len(leaf) != 1 + 32 + 1 + 1 + 32 + 8:
        raise ValueError(f"unexpected leaf length {len(leaf)}")
    if leaf[0] != 1:
        raise ValueError(f"unexpected leaf version {leaf[0]}")
    addr_hash = leaf[1:33]
    expected_addr_hash = sha256(b"elektrine-kt:" + address.lower().encode("utf-8"))
    if not hmac.compare_digest(addr_hash, expected_addr_hash):
        raise ValueError("leaf address hash mismatch")
    kind = leaf[33]
    fp_len = leaf[34]
    if kind != 4 or fp_len != 32:
        raise ValueError(f"unexpected leaf kind={kind} fp_len={fp_len}")
    if not hmac.compare_digest(leaf[35:67], manifest_sha256):
        raise ValueError("leaf digest does not match manifest_json")


def verify_manifest_bindings(entry: dict) -> dict:
    raw_manifest = entry.get("manifest_json")
    if not isinstance(raw_manifest, str) or not raw_manifest.strip():
        raise ValueError("entry missing manifest_json")
    manifest = json.loads(raw_manifest)
    if not isinstance(manifest, dict):
        raise ValueError("manifest_json must decode to a JSON object")

    kind = entry.get("kind")
    if kind == "maid_node":
        if manifest.get("wg_public_key") != entry.get("public_key"):
            raise ValueError("manifest wg_public_key disagrees with entry public_key")
        if manifest.get("agent_sha256") != entry.get("binary_sha256"):
            raise ValueError("manifest agent_sha256 disagrees with entry binary_sha256")
        server_id = manifest.get("server_id")
        if not isinstance(server_id, int) or server_id <= 0:
            raise ValueError("maid_node manifest missing valid positive server_id")
        expected_addr = f"_maid-node-{server_id}@elektrine.internal"
        if entry.get("kt_address", "").lower() != expected_addr:
            raise ValueError(
                f"maid_node kt_address {entry.get('kt_address')!r} != {expected_addr!r}"
            )
    elif kind in ("mta_relay", "mta_outbound_relay"):
        if manifest.get("hostname") != entry.get("subject"):
            raise ValueError("manifest hostname disagrees with entry subject")
        if manifest.get("public_key") != entry.get("public_key"):
            raise ValueError("manifest public_key disagrees with entry public_key")
        if kind == "mta_outbound_relay" and manifest.get("binary_sha256") is None:
            if entry.get("binary_sha256") not in (None, "", "0" * 64):
                raise ValueError(
                    "mta_outbound_relay manifest omits binary_sha256 but entry has non-zero binary_sha256"
                )
        elif manifest.get("binary_sha256") != entry.get("binary_sha256"):
            raise ValueError("manifest binary_sha256 disagrees with entry binary_sha256")
    elif kind == "edge_node":
        site_name = str(manifest.get("site_name") or "").strip().lower()
        subject = str(entry.get("subject") or "").strip().lower()
        if not site_name or site_name != subject:
            raise ValueError("manifest site_name disagrees with entry subject")
        if manifest.get("public_key") != entry.get("public_key"):
            raise ValueError("manifest public_key disagrees with entry public_key")
        if manifest.get("binary_sha256") != entry.get("binary_sha256"):
            raise ValueError("manifest binary_sha256 disagrees with entry binary_sha256")
        expected_addr = f"_edge-{site_name}@elektrine.internal"
        if entry.get("kt_address", "").lower() != expected_addr:
            raise ValueError(
                f"edge_node kt_address {entry.get('kt_address')!r} != {expected_addr!r}"
            )
    else:
        raise ValueError(f"unsupported attestation entry kind: {kind!r}")

    for field in ("version", "boot_id", "boot_digest", "kernel_release", "ram_only_verified"):
        if field in entry and entry[field] is not None:
            if (
                field == "kernel_release"
                and kind == "mta_outbound_relay"
                and manifest.get(field) is None
                and entry[field] in ("", "unknown")
            ):
                continue
            if manifest.get(field) != entry[field]:
                raise ValueError(f"manifest {field} disagrees with entry {field}")

    if entry.get("attestation_pubkey") is not None:
        if manifest.get("attestation_pubkey") != entry.get("attestation_pubkey"):
            raise ValueError(
                "manifest attestation_pubkey disagrees with entry attestation_pubkey"
            )

    if manifest.get("amd_sev_snp") is True and entry.get("amd_sev_snp") is False:
        raise ValueError("manifest claims amd_sev_snp=true but entry downgraded to false")

    if entry.get("amd_sev_snp") or entry.get("sev_snp_report"):
        if manifest.get("amd_sev_snp") is not True and not entry.get("sev_snp_report"):
            raise ValueError("entry claims SEV-SNP but manifest amd_sev_snp is not true")
        for field in (
            "sev_snp_generation",
            "sev_snp_measurement",
            "sev_snp_chip_id_fp",
        ):
            if (
                entry.get(field) is not None
                and manifest.get(field) is not None
                and manifest.get(field) != entry.get(field)
            ):
                raise ValueError(f"manifest {field} disagrees with entry {field}")
        if (
            entry.get("sev_snp_report_data_version") is not None
            and manifest.get("sev_snp_report_data_version") is not None
        ):
            if _normalize_rd_version(manifest.get("sev_snp_report_data_version")) != _normalize_rd_version(
                entry.get("sev_snp_report_data_version")
            ):
                raise ValueError(
                    "manifest sev_snp_report_data_version disagrees with entry sev_snp_report_data_version"
                )

    # If the manifest carries an embedded Ed25519 signature over canonical fields, verify it.
    if isinstance(manifest.get("signature"), str) and manifest["signature"]:
        pub_b64 = manifest.get("attestation_pubkey") or manifest.get("public_key")
        if not isinstance(pub_b64, str) or not pub_b64:
            raise ValueError("signed manifest missing public key")
        pub32 = decode_ed25519_pubkey(pub_b64)
        sig_bytes = base64.b64decode(manifest["signature"])
        version = manifest.get("version")
        if not isinstance(version, str) or not version:
            raise ValueError("signed manifest missing version")
        lines = [version]
        for k in sorted(manifest.keys()):
            if k in ("version", "attestation_pubkey", "signature"):
                continue
            v = manifest[k]
            if v is None or v == "":
                continue
            if isinstance(v, bool):
                val_str = "true" if v else "false"
            else:
                val_str = str(v)
            lines.append(f"{k}={val_str}")
        canonical = ("\n".join(lines) + "\n").encode("utf-8")
        if not verify_ed25519_signature(pub32, canonical, sig_bytes):
            raise ValueError("embedded manifest Ed25519 signature verification failed")

    return manifest


# --- Pure-Python ASN.1 DER X.509 Extension Parser ----------------------------


def read_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("unexpected end of DER input")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    elif first_len == 0x80:
        raise ValueError("indefinite DER length not allowed")
    else:
        num_octets = first_len & 0x7F
        if num_octets > 4 or offset + num_octets > len(data):
            raise ValueError("invalid DER long length")
        len_bytes = data[offset : offset + num_octets]
        if len_bytes[0] == 0:
            raise ValueError("non-canonical DER length")
        length = int.from_bytes(len_bytes, "big")
        if length < 0x80:
            raise ValueError("non-minimal DER length")
        offset += num_octets
    end = offset + length
    if end > len(data):
        raise ValueError("DER element truncated past end of buffer")
    return tag, data[offset:end], end


def decode_der_oid(oid_bytes: bytes) -> str:
    if not oid_bytes:
        raise ValueError("empty DER OID")
    first = oid_bytes[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]

    val = 0
    in_arc = False
    for b in oid_bytes[1:]:
        if not in_arc and b == 0x80:
            raise ValueError("non-canonical DER OID subidentifier")
        in_arc = True
        val = (val << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise ValueError("truncated DER OID")
    return ".".join(str(a) for a in arcs)


def decode_der_unsigned_int(der_bytes: bytes) -> int:
    tag, val, end = read_der_tlv(der_bytes, 0)
    if tag != 0x02 or end != len(der_bytes):
        raise ValueError("expected single DER INTEGER")
    if not (1 <= len(val) <= 8):
        raise ValueError(f"unexpected DER INTEGER length {len(val)}")
    if val[0] & 0x80:
        raise ValueError("negative DER INTEGER")
    if len(val) > 1 and val[0] == 0 and (val[1] & 0x80) == 0:
        raise ValueError("non-canonical DER INTEGER")
    return int.from_bytes(val, "big")


def extract_x509_extensions(cert_der: bytes) -> dict[str, bytes]:
    cert_tag, cert_body, cert_end = read_der_tlv(cert_der, 0)
    if cert_tag != 0x30 or cert_end != len(cert_der):
        raise ValueError("invalid X.509 Certificate SEQUENCE")

    tbs_tag, tbs_body, _ = read_der_tlv(cert_body, 0)
    if tbs_tag != 0x30:
        raise ValueError("invalid X.509 TBSCertificate SEQUENCE")

    pos = 0
    # Optional [0] version
    if pos < len(tbs_body) and tbs_body[pos] == 0xA0:
        _, _, pos = read_der_tlv(tbs_body, pos)

    # Mandatory fields: serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    for _ in range(6):
        _, _, pos = read_der_tlv(tbs_body, pos)

    ext_seq_bytes: bytes | None = None
    while pos < len(tbs_body):
        tag, val, pos = read_der_tlv(tbs_body, pos)
        if tag == 0xA3:
            ext_seq_bytes = val
            break

    if ext_seq_bytes is None:
        return {}

    seq_tag, seq_body, seq_end = read_der_tlv(ext_seq_bytes, 0)
    if seq_tag != 0x30 or seq_end != len(ext_seq_bytes):
        raise ValueError("invalid X.509 Extensions SEQUENCE")

    exts: dict[str, bytes] = {}
    epos = 0
    while epos < len(seq_body):
        ext_tag, ext_body, epos = read_der_tlv(seq_body, epos)
        if ext_tag != 0x30:
            raise ValueError("invalid X.509 Extension SEQUENCE")
        fpos = 0
        oid_tag, oid_raw, fpos = read_der_tlv(ext_body, fpos)
        if oid_tag != 0x06:
            raise ValueError("invalid X.509 Extension OID")
        oid = decode_der_oid(oid_raw)
        next_tag, next_val, fpos = read_der_tlv(ext_body, fpos)
        if next_tag == 0x01:  # critical BOOLEAN
            val_tag, extn_value, fpos = read_der_tlv(ext_body, fpos)
        else:
            val_tag, extn_value = next_tag, next_val
        if val_tag != 0x04 or fpos != len(ext_body):
            raise ValueError(f"invalid X.509 Extension extnValue for OID {oid}")
        if oid in exts:
            raise ValueError(f"duplicate X.509 Extension OID {oid}")
        exts[oid] = extn_value
    return exts


def decode_tcb_for_gen(tcb_bytes: bytes, generation: str) -> tuple[int | None, int, int, int, int]:
    """Decode an 8-byte SEV-SNP TCB field into (fmc_spl, bl_spl, tee_spl, snp_spl, ucode_spl)."""
    if generation == "Turin":
        return (tcb_bytes[0], tcb_bytes[1], tcb_bytes[2], tcb_bytes[3], tcb_bytes[7])
    return (None, tcb_bytes[0], tcb_bytes[1], tcb_bytes[6], tcb_bytes[7])


def verify_vcek_extensions(
    vcek_der: bytes,
    chip_id: bytes,
    bl_spl: int,
    tee_spl: int,
    snp_spl: int,
    ucode_spl: int,
    *,
    generation: str = "Milan",
    fmc_spl: int | None = None,
) -> None:
    exts = extract_x509_extensions(vcek_der)
    hwid = exts.get(OID_HWID)
    if generation == "Turin" and chip_id[8:] != b"\x00" * 56:
        raise ValueError("Turin SEV-SNP report chip_id has non-zero trailing bytes")
    expected_hwid = chip_id[:8] if generation == "Turin" else chip_id
    if hwid is None or len(hwid) != len(expected_hwid) or not hmac.compare_digest(hwid, expected_hwid):
        raise ValueError("VCEK hwID extension missing or disagrees with report chip_id")

    checks = [
        (OID_BL_SPL, bl_spl, "blSPL"),
        (OID_TEE_SPL, tee_spl, "teeSPL"),
        (OID_SNP_SPL, snp_spl, "snpSPL"),
        (OID_UCODE_SPL, ucode_spl, "ucodeSPL"),
    ]
    if generation == "Turin":
        if fmc_spl is None:
            raise ValueError("Turin VCEK verification requires fmcSPL")
        checks.insert(0, (OID_FMC_SPL, fmc_spl, "fmcSPL"))

    for oid, expected, name in checks:
        raw_ext = exts.get(oid)
        if raw_ext is None:
            raise ValueError(f"VCEK missing {name} extension ({oid})")
        actual = decode_der_unsigned_int(raw_ext)
        if actual != expected:
            raise ValueError(f"VCEK {name} ({actual}) != report {name} ({expected})")


# --- SEV-SNP Report Verification ---------------------------------------------


def der_uint(be_bytes: bytes) -> bytes:
    trimmed = be_bytes.lstrip(b"\x00") or b"\x00"
    if trimmed[0] & 0x80:
        trimmed = b"\x00" + trimmed
    return bytes([0x02, len(trimmed)]) + trimmed


def encode_ecdsa_p384_der(r_le: bytes, s_le: bytes) -> bytes:
    if r_le[48:] != b"\x00" * 24 or s_le[48:] != b"\x00" * 24:
        raise ValueError("non-zero padding in P-384 signature component")
    r_der = der_uint(r_le[:48][::-1])
    s_der = der_uint(s_le[:48][::-1])
    body = r_der + s_der
    if len(body) >= 128:
        raise ValueError("unexpected ECDSA signature DER length")
    return bytes([0x30, len(body)]) + body


def run_openssl(args: list[str], stdin_data: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        input=stdin_data,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"openssl {' '.join(args[:2])} failed: {err}")
    return proc.stdout


def split_pem_certs(pem_text: str) -> list[str]:
    return re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        pem_text,
        flags=re.DOTALL,
    )


def _normalize_rd_version(val) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val > 0:
        return val
    if isinstance(val, str):
        s = val.strip().lower()
        if s == "v3":
            return 3
        if s == "v2":
            return 2
        if s == "v1":
            return 1
    return None


def compute_expected_report_data_candidates(
    kind: str,
    public_key: str,
    manifest: dict | None = None,
    entry: dict | None = None,
) -> list[tuple[bytes, str]]:
    manifest = manifest or {}
    entry = entry or {}
    rd_ver = _normalize_rd_version(manifest.get("sev_snp_report_data_version"))
    if rd_ver is None:
        rd_ver = _normalize_rd_version(entry.get("sev_snp_report_data_version"))
    v1 = (hashlib.sha512(public_key.encode("utf-8")).digest(), "v1")

    if kind == "maid_node":
        attest_pk = manifest.get("attestation_pubkey") or entry.get("attestation_pubkey")
        agent_sha = manifest.get("agent_sha256") or entry.get("binary_sha256")
        if rd_ver == 2:
            if not isinstance(attest_pk, str) or not attest_pk:
                raise ValueError("sev_snp_report_data_version=2 requires attestation_pubkey")
            if not isinstance(agent_sha, str) or len(agent_sha) != 64:
                raise ValueError("sev_snp_report_data_version=2 requires 64-hex agent_sha256")
            preimage = (
                b"maid-sev-snp-v2\x00"
                + public_key.encode("utf-8")
                + b"\x00"
                + attest_pk.encode("utf-8")
                + b"\x00"
                + agent_sha.encode("utf-8")
            )
            return [(hashlib.sha512(preimage).digest(), "v2")]
        if (
            rd_ver is None
            and isinstance(attest_pk, str)
            and attest_pk
            and isinstance(agent_sha, str)
            and len(agent_sha) == 64
        ):
            preimage = (
                b"maid-sev-snp-v2\x00"
                + public_key.encode("utf-8")
                + b"\x00"
                + attest_pk.encode("utf-8")
                + b"\x00"
                + agent_sha.encode("utf-8")
            )
            return [(hashlib.sha512(preimage).digest(), "v2")]
        return [v1]

    if kind == "mta_relay":
        hostname = (
            (manifest.get("hostname") or entry.get("subject") or "").strip().rstrip(".").lower()
        )
        role = manifest.get("role") or ""
        boot_id = manifest.get("boot_id") or entry.get("boot_id") or ""
        if rd_ver == 2:
            if not hostname or not role or not boot_id:
                raise ValueError("mta_relay v2 REPORT_DATA requires hostname, role, and boot_id")
            preimage = (
                b"mta-inbound-sev-snp-v2\x00"
                + public_key.encode("utf-8")
                + b"\x00"
                + hostname.encode("utf-8")
                + b"\x00"
                + role.encode("utf-8")
                + b"\x00"
                + boot_id.encode("utf-8")
            )
            return [(hashlib.sha512(preimage).digest(), "v2")]
        if rd_ver is None and hostname and role and boot_id:
            preimage = (
                b"mta-inbound-sev-snp-v2\x00"
                + public_key.encode("utf-8")
                + b"\x00"
                + hostname.encode("utf-8")
                + b"\x00"
                + role.encode("utf-8")
                + b"\x00"
                + boot_id.encode("utf-8")
            )
            return [(hashlib.sha512(preimage).digest(), "v2")]
        return [v1]

    if kind == "mta_outbound_relay":
        hostname = (
            (manifest.get("hostname") or entry.get("subject") or "").strip().rstrip(".").lower()
        )
        role = manifest.get("role") or ""
        boot_id = manifest.get("boot_id") or entry.get("boot_id") or ""
        seal_key_sha = manifest.get("seal_key_sha256") or entry.get("seal_key_sha256") or ""
        if rd_ver == 2:
            if not hostname or not role or not boot_id:
                raise ValueError(
                    "mta_outbound_relay v2 REPORT_DATA requires hostname, role, and boot_id"
                )
            preimage = (
                b"mta-outbound-sev-snp-v2\x00"
                + public_key.encode("utf-8")
                + b"\x00"
                + hostname.encode("utf-8")
                + b"\x00"
                + role.encode("utf-8")
                + b"\x00"
                + boot_id.encode("utf-8")
                + b"\x00"
                + seal_key_sha.lower().encode("utf-8")
            )
            return [(hashlib.sha512(preimage).digest(), "v2")]
        if rd_ver is None and hostname and role and boot_id:
            preimage = (
                b"mta-outbound-sev-snp-v2\x00"
                + public_key.encode("utf-8")
                + b"\x00"
                + hostname.encode("utf-8")
                + b"\x00"
                + role.encode("utf-8")
                + b"\x00"
                + boot_id.encode("utf-8")
                + b"\x00"
                + seal_key_sha.lower().encode("utf-8")
            )
            return [(hashlib.sha512(preimage).digest(), "v2")]
        return [v1]

    if kind == "edge_node":
        site_name = str(manifest.get("site_name") or entry.get("subject") or "").strip().lower()
        boot_id = str(manifest.get("boot_id") or entry.get("boot_id") or "")
        ech_sha = str(manifest.get("ech_sha256") or entry.get("ech_sha256") or ("0" * 64)).lower()
        ohttp_sha = str(
            manifest.get("ohttp_sha256") or entry.get("ohttp_sha256") or ("0" * 64)
        ).lower()
        tls_spki = str(
            manifest.get("tls_spki_sha256") or entry.get("tls_spki_sha256") or ""
        ).strip().lower()
        if not site_name or not boot_id:
            raise ValueError("edge_node REPORT_DATA requires site_name and boot_id")
        if rd_ver == 3 or re.fullmatch(r"[0-9a-f]{64}", tls_spki):
            if not re.fullmatch(r"[0-9a-f]{64}", tls_spki):
                raise ValueError("edge_node v3 REPORT_DATA requires 64-hex tls_spki_sha256")
            preimage = (
                b"elektrine-edge-sev-snp-v3\x00"
                + public_key.encode("utf-8")
                + b"\x00"
                + site_name.encode("utf-8")
                + b"\x00"
                + boot_id.encode("utf-8")
                + b"\x00"
                + ech_sha.encode("utf-8")
                + b"\x00"
                + ohttp_sha.encode("utf-8")
                + b"\x00"
                + tls_spki.encode("utf-8")
            )
            return [(hashlib.sha512(preimage).digest(), "v3")]
        preimage = (
            b"elektrine-edge-sev-snp-v2\x00"
            + public_key.encode("utf-8")
            + b"\x00"
            + site_name.encode("utf-8")
            + b"\x00"
            + boot_id.encode("utf-8")
            + b"\x00"
            + ech_sha.encode("utf-8")
            + b"\x00"
            + ohttp_sha.encode("utf-8")
        )
        return [(hashlib.sha512(preimage).digest(), "v2")]

    return [v1]


def compute_expected_report_data(
    kind: str,
    public_key: str,
    manifest: dict | None = None,
    entry: dict | None = None,
) -> tuple[bytes, str]:
    return compute_expected_report_data_candidates(kind, public_key, manifest=manifest, entry=entry)[
        0
    ]


def enforce_tcb_spl_floors(
    gen: str,
    bl_spl: int,
    tee_spl: int,
    snp_spl: int,
    ucode_spl: int,
    custom_floors: dict[str, dict[str, int]] | None = None,
    *,
    fmc_spl: int | None = None,
) -> None:
    floors_map = custom_floors if custom_floors is not None else MIN_TCB_SPL_FLOORS
    floor = floors_map.get(gen)
    if floor is None:
        raise ValueError(f"no minimum TCB SPL floor configured for generation {gen!r}")
    checks = [
        ("bl_spl", bl_spl, floor.get("bl_spl", 0)),
        ("tee_spl", tee_spl, floor.get("tee_spl", 0)),
        ("snp_spl", snp_spl, floor.get("snp_spl", 0)),
        ("ucode_spl", ucode_spl, floor.get("ucode_spl", 0)),
    ]
    if "fmc_spl" in floor:
        min_fmc = floor["fmc_spl"]
        if fmc_spl is None:
            if min_fmc > 0:
                raise ValueError(f"SEV-SNP {gen} TCB missing fmc_spl for floor check")
        else:
            checks.insert(0, ("fmc_spl", fmc_spl, min_fmc))
    for name, actual, minimum in checks:
        if actual < minimum:
            raise ValueError(
                f"SEV-SNP {gen} TCB {name}={actual} is below minimum patched floor {minimum}"
            )


def verify_x509_chain_strict(ark_path: str, ask_path: str, vcek_path: str) -> None:
    # Strictly disable OpenSSL's system CA store (-no-CApath -no-CAstore) and verify
    # both ASK -> ARK and VCEK -> ASK -> ARK against only the pinned AMD ARK.
    out_ask = run_openssl(
        ["verify", "-no-CApath", "-no-CAstore", "-CAfile", ark_path, ask_path]
    ).decode("utf-8", errors="replace")
    if ": OK" not in out_ask:
        raise ValueError(f"AMD ASK chain verification did not report OK: {out_ask.strip()}")

    out_vcek = run_openssl(
        [
            "verify",
            "-no-CApath",
            "-no-CAstore",
            "-CAfile",
            ark_path,
            "-untrusted",
            ask_path,
            vcek_path,
        ]
    ).decode("utf-8", errors="replace")
    if ": OK" not in out_vcek:
        raise ValueError(f"AMD VCEK chain verification did not report OK: {out_vcek.strip()}")


def verify_sev_snp_report(
    report_b64: str,
    public_key: str,
    logged_measurement: str | None,
    generation: str | None,
    skip_kds: bool,
    kds_cache: dict,
    *,
    kind: str = "mta_relay",
    manifest: dict | None = None,
    entry: dict | None = None,
    pinned_measurements: set[str] | None = None,
    min_tcb_floors: dict[str, dict[str, int]] | None = None,
    require_report_data_v2: bool = False,
) -> str:
    raw = base64.b64decode(report_b64)
    if len(raw) != SEV_REPORT_BYTES:
        raise ValueError(f"SEV-SNP report length {len(raw)} != {SEV_REPORT_BYTES}")

    version = struct.unpack_from("<I", raw, 0)[0]
    if not 2 <= version <= 5:
        raise ValueError(f"unsupported SEV-SNP report version {version}")

    policy = struct.unpack_from("<Q", raw, 8)[0]
    if ((policy >> 19) & 1) != 0:
        raise ValueError("SEV-SNP POLICY.DEBUG is non-zero")
    if ((policy >> 18) & 1) != 0:
        raise ValueError("SEV-SNP POLICY.MIGRATE_MA is non-zero")

    vmpl = struct.unpack_from("<I", raw, 0x30)[0]
    if vmpl != 0:
        raise ValueError(f"SEV-SNP VMPL must be 0, got {vmpl}")

    sig_algo = struct.unpack_from("<I", raw, 0x34)[0]
    if sig_algo != SIG_ALGO_ECDSA_P384_SHA384:
        raise ValueError(f"unsupported SEV-SNP signature_algo {sig_algo}")

    flags = struct.unpack_from("<I", raw, 0x48)[0]
    signing_key = (flags >> 2) & 0x7
    if signing_key != 0:
        raise ValueError(f"SEV-SNP FLAGS.SIGNING_KEY must be 0 (VCEK), got {signing_key}")

    report_data = raw[0x50:0x90]
    candidates = compute_expected_report_data_candidates(
        kind, public_key, manifest=manifest, entry=entry
    )
    matched_label: str | None = None
    for expected_rd, cand_label in candidates:
        if hmac.compare_digest(report_data, expected_rd):
            matched_label = cand_label
            break
    if matched_label is None:
        tried = "/".join(lbl for _, lbl in candidates)
        raise ValueError(f"REPORT_DATA mismatch ({tried})")
    rd_label = matched_label
    if require_report_data_v2 and kind in ("maid_node", "mta_relay", "mta_outbound_relay") and rd_label != "v2":
        raise ValueError(f"{kind} SEV-SNP entry does not use v2 key-bound REPORT_DATA")

    measurement = raw[0x90:0xC0].hex()
    if logged_measurement and measurement != logged_measurement.lower():
        raise ValueError("SEV-SNP measurement mismatch vs logged field")

    if pinned_measurements:
        if measurement not in pinned_measurements:
            raise ValueError(
                f"SEV-SNP launch measurement {measurement} is not in pinned --expected-measurement allowlist"
            )
        meas_status = "measurement=pinned"
    else:
        meas_status = "measurement=unpinned(self-reported)"

    gen = generation or "Milan"
    if gen not in ARK_FINGERPRINTS:
        raise ValueError(f"unknown AMD generation {gen!r}")

    fmc_spl, bl_spl, tee_spl, snp_spl, ucode_spl = decode_tcb_for_gen(raw[0x180:0x188], gen)
    chip_id = raw[0x1A0:0x1E0]
    if chip_id == b"\x00" * 64:
        raise ValueError("zero chip_id in SEV-SNP report")

    if manifest and manifest.get("sev_snp_chip_id_fp"):
        expected_fp = sha256(chip_id).hex()[:16]
        if manifest["sev_snp_chip_id_fp"].lower() != expected_fp:
            raise ValueError("SEV-SNP chip_id fingerprint disagrees with manifest")

    committed_tcb = raw[0x1E0:0x1E8]
    has_committed = committed_tcb != b"\x00" * 8
    if has_committed:
        c_fmc, c_bl, c_tee, c_snp, c_ucode = decode_tcb_for_gen(committed_tcb, gen)
        enforce_tcb_spl_floors(
            gen,
            c_bl,
            c_tee,
            c_snp,
            c_ucode,
            custom_floors=min_tcb_floors,
            fmc_spl=c_fmc,
        )

    # SEV-SNP ABI: LAUNCH_TCB is at offset 0x1F0..0x1F8 (8 bytes).
    launch_tcb = raw[0x1F0:0x1F8]
    has_launch = launch_tcb != b"\x00" * 8
    if has_launch:
        l_fmc, l_bl, l_tee, l_snp, l_ucode = decode_tcb_for_gen(launch_tcb, gen)
        enforce_tcb_spl_floors(
            gen,
            l_bl,
            l_tee,
            l_snp,
            l_ucode,
            custom_floors=min_tcb_floors,
            fmc_spl=l_fmc,
        )

    # SEV-SNP ABI: CURRENT_TCB is at offset 0x38..0x40 (8 bytes).
    current_tcb = raw[0x38:0x40]
    if current_tcb != b"\x00" * 8:
        cur_fmc, cur_bl, cur_tee, cur_snp, cur_ucode = decode_tcb_for_gen(current_tcb, gen)
        enforce_tcb_spl_floors(
            gen,
            cur_bl,
            cur_tee,
            cur_snp,
            cur_ucode,
            custom_floors=min_tcb_floors,
            fmc_spl=cur_fmc,
        )

    # Match server-side `Elektrine.Security.SevSnp` & `sev_snp_browser_verify.js`:
    # Some Milan SEV-SNP hypervisors (e.g. Servury Blackbox) pin `reported_tcb`
    # via SNP_SET_EXT_CONFIG to `snp_spl = 23` for VCEK/sealed-key stability
    # across host PSP updates while running patched PSP firmware
    # (`committed_tcb.snp_spl >= 24`, `launch_tcb.snp_spl >= 24`) and patched
    # microcode (`ucode_spl >= 213`). When both `committed_tcb` and `launch_tcb`
    # are present and pass the full Milan floor, allow `reported_tcb.snp_spl >= 23`.
    reported_floors = min_tcb_floors
    if (
        min_tcb_floors is None
        and gen == "Milan"
        and has_committed
        and has_launch
        and MIN_TCB_SPL_FLOORS["Milan"]["snp_spl"] == 24
    ):
        reported_floors = {
            **MIN_TCB_SPL_FLOORS,
            "Milan": {**MIN_TCB_SPL_FLOORS["Milan"], "snp_spl": 23},
        }
    enforce_tcb_spl_floors(
        gen,
        bl_spl,
        tee_spl,
        snp_spl,
        ucode_spl,
        custom_floors=reported_floors,
        fmc_spl=fmc_spl,
    )

    if skip_kds:
        return f"parsed v{version} ({gen}, rd={rd_label}, {meas_status}, KDS skipped)"

    if gen not in kds_cache:
        chain_pem = fetch_bytes(f"{KDS_BASE_URL}/{urllib.parse.quote(gen)}/cert_chain").decode(
            "utf-8"
        )
        certs = split_pem_certs(chain_pem)
        if len(certs) != 2:
            raise ValueError(f"expected 2 certs in AMD {gen} chain, got {len(certs)}")
        ark_pem = None
        ask_pem = None
        for cert_pem in certs:
            der = run_openssl(["x509", "-outform", "DER"], cert_pem.encode("utf-8"))
            fp = hashlib.sha256(der).hexdigest()
            if hmac.compare_digest(fp, ARK_FINGERPRINTS[gen]):
                ark_pem = cert_pem + "\n"
            else:
                ask_pem = cert_pem + "\n"
        if not ark_pem or not ask_pem:
            raise ValueError(f"AMD {gen} ARK fingerprint did not match pinned root")
        kds_cache[gen] = (ark_pem, ask_pem)

    ark_pem, ask_pem = kds_cache[gen]
    kds_hwid = chip_id[:8].hex() if gen == "Turin" else chip_id.hex()
    if gen == "Turin":
        vcek_url = (
            f"{KDS_BASE_URL}/{urllib.parse.quote(gen)}/{kds_hwid}"
            f"?fmcSPL={fmc_spl:02d}&blSPL={bl_spl:02d}&teeSPL={tee_spl:02d}"
            f"&snpSPL={snp_spl:02d}&ucodeSPL={ucode_spl:02d}"
        )
    else:
        vcek_url = (
            f"{KDS_BASE_URL}/{urllib.parse.quote(gen)}/{kds_hwid}"
            f"?blSPL={bl_spl:02d}&teeSPL={tee_spl:02d}&snpSPL={snp_spl:02d}&ucodeSPL={ucode_spl:02d}"
        )
    if vcek_url not in kds_cache:
        vcek_raw = fetch_bytes(vcek_url)
        if b"-----BEGIN CERTIFICATE-----" in vcek_raw:
            vcek_pem = vcek_raw.decode("utf-8")
            vcek_der = run_openssl(["x509", "-outform", "DER"], vcek_raw)
        else:
            vcek_der = vcek_raw
            vcek_pem = run_openssl(
                ["x509", "-inform", "DER", "-outform", "PEM"], vcek_raw
            ).decode("utf-8")
        kds_cache[vcek_url] = (vcek_pem, vcek_der)
    vcek_pem, vcek_der = kds_cache[vcek_url]

    verify_vcek_extensions(
        vcek_der,
        chip_id,
        bl_spl,
        tee_spl,
        snp_spl,
        ucode_spl,
        generation=gen,
        fmc_spl=fmc_spl,
    )

    signed_body = raw[:SEV_SIGNED_BODY_BYTES]
    sig_der = encode_ecdsa_p384_der(raw[672:744], raw[744:816])

    with tempfile.TemporaryDirectory(prefix="maid-verify-") as tmp:
        ark_path = os.path.join(tmp, "ark.pem")
        ask_path = os.path.join(tmp, "ask.pem")
        vcek_path = os.path.join(tmp, "vcek.pem")
        pub_path = os.path.join(tmp, "vcek.pub")
        body_path = os.path.join(tmp, "body.bin")
        sig_path = os.path.join(tmp, "sig.der")

        for path, data in (
            (ark_path, ark_pem.encode("utf-8")),
            (ask_path, ask_pem.encode("utf-8")),
            (vcek_path, vcek_pem.encode("utf-8")),
            (body_path, signed_body),
            (sig_path, sig_der),
        ):
            with open(path, "wb") as f:
                f.write(data)

        verify_x509_chain_strict(ark_path, ask_path, vcek_path)
        pub_pem = run_openssl(["x509", "-in", vcek_path, "-pubkey", "-noout"])
        with open(pub_path, "wb") as f:
            f.write(pub_pem)
        run_openssl(["dgst", "-sha384", "-verify", pub_path, "-signature", sig_path, body_path])

    return f"verified via AMD KDS ({gen}, rd={rd_label}, {meas_status})"


def parse_expected_measurements(raw_values: list[str] | None) -> set[str]:
    pinned: set[str] = set()
    for raw in raw_values or []:
        for token in re.split(r"[\s,;]+", raw.strip()):
            if not token:
                continue
            val = token.split(":", 1)[-1].strip().lower()
            if not MEASUREMENT_HEX_RE.fullmatch(val):
                raise ValueError(f"invalid 96-hex SEV-SNP measurement: {token!r}")
            pinned.add(val)
    return pinned


def parse_witness_args(raw_values: list[str] | None) -> dict[str, bytes]:
    if not raw_values:
        return {name: decode_ed25519_pubkey(pk) for name, pk in DEFAULT_KT_WITNESSES.items()}
    witnesses: dict[str, bytes] = {}
    for item in raw_values:
        if "=" not in item:
            raise ValueError(f"invalid --witness format (expected name=base64_pubkey): {item!r}")
        name, pk_b64 = item.split("=", 1)
        name = name.strip()
        if not name:
            raise ValueError(f"empty witness name in {item!r}")
        witnesses[name] = decode_ed25519_pubkey(pk_b64)
    return witnesses


def verify_head_against_checkpoint(
    checkpoint: dict,
    tree_size: int,
    head_root: bytes,
    *,
    base_url: str,
    allow_insecure_http: bool = False,
) -> str:
    cp_size = int(checkpoint["size"])
    cp_root = checkpoint["root_bytes"]
    if tree_size > cp_size:
        raise ValueError(
            f"unsigned kt_head size ({tree_size}) exceeds signed checkpoint size ({cp_size}); "
            "refusing unauthenticated tree extension"
        )
    if tree_size == cp_size:
        if not hmac.compare_digest(cp_root, head_root):
            raise ValueError(
                "/api/kt/checkpoint root disagrees with /api/attestations/log kt_head"
            )
        return "exact"

    q_cons = urllib.parse.urlencode({"old_size": tree_size, "new_size": cp_size})
    cons_resp = fetch_json(
        f"{base_url}/api/kt/consistency?{q_cons}",
        allow_insecure_http=allow_insecure_http,
    )
    verify_consistency_proof(tree_size, cp_size, head_root, cp_root, cons_resp["proof"])
    return f"consistent({tree_size}->{cp_size})"


def _select_latest_entries(entries: list[dict]) -> list[dict]:
    """Select the newest entry (highest integer kt_position) per (kind, subject)."""

    def _kt_pos(entry: dict) -> int:
        raw = entry.get("kt_position")
        if isinstance(raw, bool) or raw is None:
            raise ValueError(f"entry missing integer kt_position: {entry.get('subject')!r}")
        return int(raw)

    ordered = sorted(entries, key=_kt_pos, reverse=True)
    seen_subjects: set[tuple[str, str]] = set()
    latest_entries: list[dict] = []
    for entry in ordered:
        key = (str(entry.get("kind") or ""), str(entry.get("subject") or "").lower())
        if key not in seen_subjects:
            seen_subjects.add(key)
            latest_entries.append(entry)
    return latest_entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Elektrine KT and SEV-SNP attestations.")
    parser.add_argument("--base-url", default="https://elektrine.com")
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument(
        "--kind",
        choices=("maid_node", "mta_relay", "mta_outbound_relay", "edge_node"),
        default=None,
        help="Optional attestation log kind filter.",
    )
    parser.add_argument("--skip-amd-kds", action="store_true")
    parser.add_argument("--kt-origin", default=DEFAULT_KT_ORIGIN)
    parser.add_argument(
        "--kt-pubkey",
        default=DEFAULT_KT_PUBKEY_B64,
        help="Pinned base64 Ed25519 public key for the KT log checkpoint.",
    )
    parser.add_argument(
        "--witness",
        action="append",
        help="Pinned witness key as name=base64_pubkey (repeatable; defaults to Elektrine witnesses).",
    )
    parser.add_argument(
        "--witness-quorum",
        type=int,
        default=1,
        help="Minimum number of verified witness cosignatures required on the checkpoint (default: 1).",
    )
    parser.add_argument(
        "--expected-measurement",
        action="append",
        help="Pinned 96-hex SEV-SNP UKI launch measurement allowlist (repeatable; checks latest entry per subject unless --all-entries is passed).",
    )
    parser.add_argument(
        "--latest",
        action="store_true",
        help="Verify only the latest log entry per (kind, subject) instead of all historical entries.",
    )
    parser.add_argument(
        "--all-entries",
        action="store_true",
        help="Verify every historical entry in the log window even when --expected-measurement is set.",
    )
    parser.add_argument(
        "--require-report-data-v2",
        action="store_true",
        help="Fail on legacy v1 Maid SEV-SNP entries that do not bind attestation_pubkey & agent_sha256.",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        help="Allow http:// URLs strictly for localhost/127.0.0.1/::1 testing.",
    )
    args = parser.parse_args(argv)

    try:
        log_pubkey32 = decode_ed25519_pubkey(args.kt_pubkey)
        witness_pubkeys = parse_witness_args(args.witness)
        pinned_measurements = parse_expected_measurements(args.expected_measurement)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: invalid CLI configuration: {exc}", file=sys.stderr)
        return 1

    base = args.base_url.rstrip("/")
    try:
        log_params = {"limit": str(args.limit)}
        if args.kind:
            log_params["kind"] = args.kind
        log_data = fetch_json(
            f"{base}/api/attestations/log?{urllib.parse.urlencode(log_params)}",
            allow_insecure_http=args.allow_insecure_http,
        )
        checkpoint_text = fetch_bytes(
            f"{base}/api/kt/checkpoint",
            allow_insecure_http=args.allow_insecure_http,
        ).decode("utf-8")

        kt_head = log_data["kt_head"]
        tree_size = int(kt_head["size"])
        expected_root = base64.b64decode(kt_head["root"])
        if len(expected_root) != 32:
            raise ValueError("kt_head root is not 32 bytes")

        checkpoint = parse_checkpoint(checkpoint_text)
        verified_witnesses = verify_checkpoint_signatures(
            checkpoint,
            expected_origin=args.kt_origin,
            log_pubkey32=log_pubkey32,
            witness_pubkeys=witness_pubkeys,
            witness_quorum=args.witness_quorum,
        )

        consistency_status = verify_head_against_checkpoint(
            checkpoint,
            tree_size,
            expected_root,
            base_url=base,
            allow_insecure_http=args.allow_insecure_http,
        )
        anchor_size = int(checkpoint["size"])
        anchor_root = checkpoint["root_bytes"]
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: checkpoint/KT verification failed: {exc}", file=sys.stderr)
        return 1

    print(
        f"KT size={tree_size} checkpoint_size={anchor_size} "
        f"consistency={consistency_status} "
        f"verified_log={args.kt_origin} "
        f"verified_witnesses={','.join(verified_witnesses) or 'none'}"
    )

    entries = log_data.get("entries", [])
    if not entries:
        print("FAIL: no entries returned by /api/attestations/log", file=sys.stderr)
        return 1

    if (args.latest or pinned_measurements) and not args.all_entries:
        try:
            entries = _select_latest_entries(entries)
        except (TypeError, ValueError) as exc:
            print(f"FAIL: invalid kt_position in attestation log entries: {exc}", file=sys.stderr)
            return 1

    kds_cache: dict = {}
    failures = 0

    for entry in entries:
        pos = entry["kt_position"]
        subject = entry["subject"]
        kind = entry["kind"]
        bin_short = entry["binary_sha256"][:12]
        try:
            pos_int = int(pos)
            if pos_int < 0 or pos_int >= anchor_size:
                raise ValueError(
                    f"entry kt_position={pos_int} is outside signed checkpoint size={anchor_size}"
                )

            manifest = verify_manifest_bindings(entry)

            manifest_bytes = entry["manifest_json"].encode("utf-8")
            manifest_digest = sha256(manifest_bytes)
            expected_fp = f"manifest:{manifest_digest.hex()}"
            if entry["manifest_fingerprint"] != expected_fp:
                raise ValueError("manifest_fingerprint does not match SHA-256(manifest_json)")

            q = urllib.parse.urlencode(
                {
                    "address": entry["kt_address"],
                    "fingerprint": expected_fp,
                    "size": anchor_size,
                }
            )
            proof = fetch_json(
                f"{base}/api/kt/proof?{q}",
                allow_insecure_http=args.allow_insecure_http,
            )
            if int(proof["position"]) != pos_int:
                raise ValueError(f"proof position {proof['position']} != {pos_int}")

            leaf = base64.b64decode(proof["leaf"])
            verify_leaf_bytes(leaf, entry["kt_address"], manifest_digest)
            verify_inclusion_proof(leaf, pos_int, anchor_size, proof["path"], anchor_root)

            if entry.get("sev_snp_report"):
                sev_status = verify_sev_snp_report(
                    entry["sev_snp_report"],
                    entry["public_key"],
                    manifest.get("sev_snp_measurement"),
                    manifest.get("sev_snp_generation"),
                    args.skip_amd_kds,
                    kds_cache,
                    kind=kind,
                    manifest=manifest,
                    entry=entry,
                    pinned_measurements=pinned_measurements or None,
                    require_report_data_v2=args.require_report_data_v2,
                )
            elif entry.get("amd_sev_snp"):
                raise ValueError("amd_sev_snp=true but sev_snp_report is missing")
            elif pinned_measurements:
                raise ValueError(
                    "sev_snp_report is missing while --expected-measurement is required"
                )
            elif args.require_report_data_v2:
                raise ValueError(
                    "sev_snp_report is missing while --require-report-data-v2 is required"
                )
            else:
                sev_status = "none (No SEV-SNP)"

            print(
                f"PASS KT #{pos} {subject} ({kind}) bin={bin_short} "
                f"kt=ok sev_snp={sev_status}"
            )
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL KT #{pos} {subject} ({kind}): {exc}", file=sys.stderr)

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
