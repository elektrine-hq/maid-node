#!/usr/bin/env python3
"""
Standalone verifier for Elektrine's Key Transparency attestation log and
AMD SEV-SNP hardware reports. Uses only Python 3 stdlib and the `openssl` CLI.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

ARK_FINGERPRINTS = {
    "Milan": "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
    "Genoa": "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",
}

KDS_BASE_URL = "https://kdsintf.amd.com/vcek/v1"
SEV_REPORT_BYTES = 1184
SEV_SIGNED_BODY_BYTES = 672
SIG_ALGO_ECDSA_P384_SHA384 = 1


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "maid-node-verify/1.0"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read()


def fetch_json(url: str) -> dict:
    return json.loads(fetch_bytes(url).decode("utf-8"))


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
    if current != expected_root:
        raise ValueError(
            f"merkle root mismatch: got {base64.b64encode(current).decode()}, "
            f"expected {base64.b64encode(expected_root).decode()}"
        )


def parse_checkpoint(note_text: str) -> dict:
    parts = note_text.split("\n\n", 1)
    header_lines = parts[0].splitlines()
    if len(header_lines) < 3:
        raise ValueError("malformed checkpoint note")
    origin = header_lines[0].strip()
    size = int(header_lines[1].strip())
    root_b64 = header_lines[2].strip()
    sigs = []
    if len(parts) == 2:
        for line in parts[1].splitlines():
            line = line.strip()
            if line.startswith("\u2014 "):
                sigs.append(line[2:].split(" ", 1)[0])
    return {"origin": origin, "size": size, "root_b64": root_b64, "signers": sigs}


def verify_leaf_bytes(leaf: bytes, address: str, manifest_sha256: bytes) -> None:
    if len(leaf) != 1 + 32 + 1 + 1 + 32 + 8:
        raise ValueError(f"unexpected leaf length {len(leaf)}")
    if leaf[0] != 1:
        raise ValueError(f"unexpected leaf version {leaf[0]}")
    addr_hash = leaf[1:33]
    expected_addr_hash = sha256(b"elektrine-kt:" + address.lower().encode("utf-8"))
    if addr_hash != expected_addr_hash:
        raise ValueError("leaf address hash mismatch")
    kind = leaf[33]
    fp_len = leaf[34]
    if kind != 4 or fp_len != 32:
        raise ValueError(f"unexpected leaf kind={kind} fp_len={fp_len}")
    if leaf[35:67] != manifest_sha256:
        raise ValueError("leaf digest does not match manifest_json")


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


def verify_sev_snp_report(
    report_b64: str,
    public_key: str,
    expected_measurement: str | None,
    generation: str | None,
    skip_kds: bool,
    kds_cache: dict,
) -> str:
    raw = base64.b64decode(report_b64)
    if len(raw) != SEV_REPORT_BYTES:
        raise ValueError(f"SEV-SNP report length {len(raw)} != {SEV_REPORT_BYTES}")

    version = struct.unpack_from("<I", raw, 0)[0]
    if not 2 <= version <= 5:
        raise ValueError(f"unsupported SEV-SNP report version {version}")

    policy = struct.unpack_from("<Q", raw, 8)[0]
    debug_bit = (policy >> 19) & 1
    if debug_bit != 0:
        raise ValueError("SEV-SNP POLICY.DEBUG is non-zero")

    sig_algo = struct.unpack_from("<I", raw, 52)[0]
    if sig_algo != SIG_ALGO_ECDSA_P384_SHA384:
        raise ValueError(f"unsupported SEV-SNP signature_algo {sig_algo}")

    report_data = raw[0x50:0x90]
    expected_report_data = hashlib.sha512(public_key.encode("utf-8")).digest()
    if report_data != expected_report_data:
        raise ValueError("REPORT_DATA != SHA-512(public_key)")

    measurement = raw[0x90:0xC0].hex()
    if expected_measurement and measurement != expected_measurement.lower():
        raise ValueError("SEV-SNP measurement mismatch vs logged field")

    bl_spl = raw[0x180]
    tee_spl = raw[0x181]
    snp_spl = raw[0x186]
    ucode_spl = raw[0x187]
    chip_id = raw[0x1A0:0x1E0]
    if chip_id == b"\x00" * 64:
        raise ValueError("zero chip_id in SEV-SNP report")

    if skip_kds:
        return f"parsed v{version} (KDS skipped)"

    gen = generation or "Milan"
    if gen not in ARK_FINGERPRINTS:
        raise ValueError(f"unknown AMD generation {gen!r}")

    if gen not in kds_cache:
        chain_pem = fetch_bytes(f"{KDS_BASE_URL}/{urllib.parse.quote(gen)}/cert_chain").decode("utf-8")
        certs = split_pem_certs(chain_pem)
        if len(certs) != 2:
            raise ValueError(f"expected 2 certs in AMD {gen} chain, got {len(certs)}")
        ark_pem = None
        ask_pem = None
        for cert_pem in certs:
            der = run_openssl(["x509", "-outform", "DER"], cert_pem.encode("utf-8"))
            fp = hashlib.sha256(der).hexdigest()
            if fp == ARK_FINGERPRINTS[gen]:
                ark_pem = cert_pem + "\n"
            else:
                ask_pem = cert_pem + "\n"
        if not ark_pem or not ask_pem:
            raise ValueError(f"AMD {gen} ARK fingerprint did not match pinned root")
        kds_cache[gen] = (ark_pem, ask_pem)

    ark_pem, ask_pem = kds_cache[gen]
    vcek_url = (
        f"{KDS_BASE_URL}/{urllib.parse.quote(gen)}/{chip_id.hex()}"
        f"?blSPL={bl_spl:02d}&teeSPL={tee_spl:02d}&snpSPL={snp_spl:02d}&ucodeSPL={ucode_spl:02d}"
    )
    if vcek_url not in kds_cache:
        vcek_raw = fetch_bytes(vcek_url)
        if b"-----BEGIN CERTIFICATE-----" in vcek_raw:
            vcek_pem = vcek_raw.decode("utf-8")
        else:
            vcek_pem = run_openssl(["x509", "-inform", "DER", "-outform", "PEM"], vcek_raw).decode("utf-8")
        kds_cache[vcek_url] = vcek_pem
    vcek_pem = kds_cache[vcek_url]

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

        run_openssl(["verify", "-CAfile", ark_path, "-untrusted", ask_path, vcek_path])
        pub_pem = run_openssl(["x509", "-in", vcek_path, "-pubkey", "-noout"])
        with open(pub_path, "wb") as f:
            f.write(pub_pem)
        run_openssl(["dgst", "-sha384", "-verify", pub_path, "-signature", sig_path, body_path])

    return f"verified via AMD KDS ({gen})"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Elektrine KT and SEV-SNP attestations.")
    parser.add_argument("--base-url", default="https://elektrine.com")
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument("--skip-amd-kds", action="store_true")
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    log_data = fetch_json(f"{base}/api/attestations/log?limit={args.limit}")
    checkpoint_text = fetch_bytes(f"{base}/api/kt/checkpoint").decode("utf-8")

    kt_head = log_data["kt_head"]
    tree_size = int(kt_head["size"])
    expected_root = base64.b64decode(kt_head["root"])
    checkpoint = parse_checkpoint(checkpoint_text)

    if checkpoint["size"] == tree_size and checkpoint["root_b64"] != kt_head["root"]:
        print("FAIL: /api/kt/checkpoint root disagrees with /api/attestations/log kt_head", file=sys.stderr)
        return 1

    print(
        f"KT size={tree_size} checkpoint_size={checkpoint['size']} "
        f"signers={','.join(checkpoint['signers']) or 'none'}"
    )

    entries = log_data.get("entries", [])
    if not entries:
        print("FAIL: no entries returned by /api/attestations/log", file=sys.stderr)
        return 1

    kds_cache: dict = {}
    failures = 0

    for entry in entries:
        pos = entry["kt_position"]
        subject = entry["subject"]
        kind = entry["kind"]
        bin_short = entry["binary_sha256"][:12]
        try:
            manifest_bytes = entry["manifest_json"].encode("utf-8")
            manifest_digest = sha256(manifest_bytes)
            expected_fp = f"manifest:{manifest_digest.hex()}"
            if entry["manifest_fingerprint"] != expected_fp:
                raise ValueError("manifest_fingerprint does not match SHA-256(manifest_json)")

            q = urllib.parse.urlencode(
                {
                    "address": entry["kt_address"],
                    "fingerprint": expected_fp,
                    "size": tree_size,
                }
            )
            proof = fetch_json(f"{base}/api/kt/proof?{q}")
            if int(proof["position"]) != int(pos):
                raise ValueError(f"proof position {proof['position']} != {pos}")

            leaf = base64.b64decode(proof["leaf"])
            verify_leaf_bytes(leaf, entry["kt_address"], manifest_digest)
            verify_inclusion_proof(leaf, int(pos), tree_size, proof["path"], expected_root)

            if entry.get("sev_snp_report"):
                sev_status = verify_sev_snp_report(
                    entry["sev_snp_report"],
                    entry["public_key"],
                    entry.get("sev_snp_measurement"),
                    entry.get("sev_snp_generation"),
                    args.skip_amd_kds,
                    kds_cache,
                )
            elif entry.get("amd_sev_snp"):
                raise ValueError("amd_sev_snp=true but sev_snp_report is missing")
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
