#!/usr/bin/env python3
"""Regression tests for verify_attestations.py (CRIT-3 & CRIT-4)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_attestations as va


def _openssl(args: list[str], stdin_data: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        input=stdin_data,
        capture_output=True,
        check=True,
    )
    return proc.stdout


def _gen_ed25519_keypair(tmpdir: str, name: str) -> tuple[str, bytes]:
    priv_path = os.path.join(tmpdir, f"{name}.pem")
    pub_der_path = os.path.join(tmpdir, f"{name}.pub.der")
    _openssl(["genpkey", "-algorithm", "ED25519", "-out", priv_path])
    _openssl(["pkey", "-in", priv_path, "-pubout", "-outform", "DER", "-out", pub_der_path])
    with open(pub_der_path, "rb") as f:
        pub_der = f.read()
    assert pub_der[:12] == va.ED25519_SPKI_PREFIX
    return priv_path, pub_der[12:]


def _sign_ed25519(priv_path: str, message: bytes, tmpdir: str) -> bytes:
    msg_path = os.path.join(tmpdir, "sign_msg.bin")
    sig_path = os.path.join(tmpdir, "sign_sig.bin")
    with open(msg_path, "wb") as f:
        f.write(message)
    _openssl(["pkeyutl", "-sign", "-inkey", priv_path, "-rawin", "-in", msg_path, "-out", sig_path])
    with open(sig_path, "rb") as f:
        return f.read()


def _parse_ecdsa_der_rs(der: bytes) -> tuple[bytes, bytes]:
    tag, body, end = va.read_der_tlv(der, 0)
    assert tag == 0x30 and end == len(der)
    r_tag, r_val, pos = va.read_der_tlv(body, 0)
    s_tag, s_val, pos2 = va.read_der_tlv(body, pos)
    assert r_tag == 0x02 and s_tag == 0x02 and pos2 == len(body)
    r_be = r_val.lstrip(b"\x00").rjust(48, b"\x00")
    s_be = s_val.lstrip(b"\x00").rjust(48, b"\x00")
    return r_be[::-1].ljust(72, b"\x00"), s_be[::-1].ljust(72, b"\x00")


def _build_signed_sev_snp_report(
    vcek_priv_path: str,
    tmpdir: str,
    *,
    report_data: bytes,
    chip_id: bytes,
    measurement: bytes,
    policy: int = 0x30000,  # ABI/SMT bits, DEBUG=0, MIGRATE_MA=0
    vmpl: int = 0,
    flags: int = 0,  # SIGNING_KEY=0 (VCEK)
    bl_spl: int = 4,
    tee_spl: int = 0,
    snp_spl: int = 24,
    ucode_spl: int = 213,
) -> str:
    buf = bytearray(va.SEV_REPORT_BYTES)
    struct.pack_into("<I", buf, 0, 2)  # version = 2
    struct.pack_into("<Q", buf, 8, policy)
    struct.pack_into("<I", buf, 0x30, vmpl)
    struct.pack_into("<I", buf, 0x34, va.SIG_ALGO_ECDSA_P384_SHA384)
    struct.pack_into("<I", buf, 0x48, flags)
    buf[0x50:0x90] = report_data
    buf[0x90:0xC0] = measurement
    buf[0x180] = bl_spl
    buf[0x181] = tee_spl
    buf[0x186] = snp_spl
    buf[0x187] = ucode_spl
    buf[0x1A0:0x1E0] = chip_id

    body_path = os.path.join(tmpdir, "sev_body.bin")
    sig_path = os.path.join(tmpdir, "sev_sig.der")
    with open(body_path, "wb") as f:
        f.write(buf[: va.SEV_SIGNED_BODY_BYTES])
    _openssl(["dgst", "-sha384", "-sign", vcek_priv_path, "-out", sig_path, body_path])
    with open(sig_path, "rb") as f:
        sig_der = f.read()
    r_le, s_le = _parse_ecdsa_der_rs(sig_der)
    buf[672:744] = r_le
    buf[744:816] = s_le
    return base64.b64encode(bytes(buf)).decode("ascii")


def _der_int_hex(value: int) -> str:
    raw = va.der_uint(value.to_bytes((value.bit_length() + 7) // 8 or 1, "big"))
    return raw.hex().upper()


def _build_amd_pki(
    tmpdir: str,
    *,
    chip_id: bytes,
    bl_spl: int = 4,
    tee_spl: int = 0,
    snp_spl: int = 24,
    ucode_spl: int = 213,
    omit_hwid: bool = False,
) -> tuple[str, str, str, str, bytes]:
    ark_key = os.path.join(tmpdir, "ark.key")
    ask_key = os.path.join(tmpdir, "ask.key")
    vcek_key = os.path.join(tmpdir, "vcek.key")
    ark_pem_path = os.path.join(tmpdir, "ark.pem")
    ask_csr = os.path.join(tmpdir, "ask.csr")
    ask_pem_path = os.path.join(tmpdir, "ask.pem")
    vcek_csr = os.path.join(tmpdir, "vcek.csr")
    vcek_pem_path = os.path.join(tmpdir, "vcek.pem")

    for k in (ark_key, ask_key, vcek_key):
        _openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", k])

    ca_ext = os.path.join(tmpdir, "ca.ext")
    with open(ca_ext, "w") as f:
        f.write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")

    _openssl(
        [
            "req",
            "-x509",
            "-new",
            "-key",
            ark_key,
            "-sha384",
            "-days",
            "365",
            "-subj",
            "/CN=Test-AMD-ARK",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-out",
            ark_pem_path,
        ]
    )
    _openssl(["req", "-new", "-key", ask_key, "-subj", "/CN=Test-AMD-ASK", "-out", ask_csr])
    _openssl(
        [
            "x509",
            "-req",
            "-in",
            ask_csr,
            "-CA",
            ark_pem_path,
            "-CAkey",
            ark_key,
            "-CAcreateserial",
            "-sha384",
            "-days",
            "365",
            "-extfile",
            ca_ext,
            "-out",
            ask_pem_path,
        ]
    )

    vcek_ext = os.path.join(tmpdir, "vcek.ext")
    ext_lines = [
        "basicConstraints=critical,CA:FALSE",
        "keyUsage=critical,digitalSignature",
        f"{va.OID_BL_SPL}=DER:{_der_int_hex(bl_spl)}",
        f"{va.OID_TEE_SPL}=DER:{_der_int_hex(tee_spl)}",
        f"{va.OID_SNP_SPL}=DER:{_der_int_hex(snp_spl)}",
        f"{va.OID_UCODE_SPL}=DER:{_der_int_hex(ucode_spl)}",
    ]
    if not omit_hwid:
        ext_lines.append(f"{va.OID_HWID}=DER:{chip_id.hex().upper()}")
    with open(vcek_ext, "w") as f:
        f.write("\n".join(ext_lines) + "\n")

    _openssl(["req", "-new", "-key", vcek_key, "-subj", "/CN=Test-AMD-VCEK", "-out", vcek_csr])
    _openssl(
        [
            "x509",
            "-req",
            "-in",
            vcek_csr,
            "-CA",
            ask_pem_path,
            "-CAkey",
            ask_key,
            "-CAcreateserial",
            "-sha384",
            "-days",
            "365",
            "-extfile",
            vcek_ext,
            "-out",
            vcek_pem_path,
        ]
    )

    ark_der = _openssl(["x509", "-in", ark_pem_path, "-outform", "DER"])
    vcek_der = _openssl(["x509", "-in", vcek_pem_path, "-outform", "DER"])
    ark_fp = hashlib.sha256(ark_der).hexdigest()
    with open(ark_pem_path, encoding="utf-8") as f:
        ark_pem_text = f.read()
    with open(ask_pem_path, encoding="utf-8") as f:
        ask_pem_text = f.read()
    return (ark_fp, ark_pem_text, ask_pem_text, vcek_key, vcek_der)


def _merkle_root(leaf_hashes: list[bytes]) -> bytes:
    if not leaf_hashes:
        return va.sha256(b"")
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]
    k = 1 << ((len(leaf_hashes) - 1).bit_length() - 1)
    return va.kt_node_hash(_merkle_root(leaf_hashes[:k]), _merkle_root(leaf_hashes[k:]))


def _subproof(m: int, hashes: list[bytes], complete: bool) -> list[bytes]:
    n = len(hashes)
    if m == n:
        return [] if complete else [_merkle_root(hashes)]
    k = 1 << ((n - 1).bit_length() - 1)
    if m <= k:
        return _subproof(m, hashes[:k], complete) + [_merkle_root(hashes[k:])]
    return _subproof(m - k, hashes[k:], False) + [_merkle_root(hashes[:k])]


def _inclusion_path(index: int, leaf_hashes: list[bytes]) -> list[bytes]:
    n = len(leaf_hashes)
    if n <= 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if index < k:
        return _inclusion_path(index, leaf_hashes[:k]) + [_merkle_root(leaf_hashes[k:])]
    return _inclusion_path(index - k, leaf_hashes[k:]) + [_merkle_root(leaf_hashes[:k])]


def _make_kt_leaf(address: str, manifest_bytes: bytes, timestamp: int = 1_760_000_000) -> bytes:
    addr_hash = va.sha256(b"elektrine-kt:" + address.lower().encode("utf-8"))
    manifest_digest = va.sha256(manifest_bytes)
    return b"\x01" + addr_hash + bytes([4, 32]) + manifest_digest + struct.pack(">Q", timestamp)


def _build_signed_checkpoint(
    tmpdir: str,
    origin: str,
    size: int,
    root: bytes,
    log_priv: str,
    log_pub: bytes,
    wit_name: str,
    wit_priv: str,
    wit_pub: bytes,
) -> str:
    root_b64 = base64.b64encode(root).decode()
    body = f"{origin}\n{size}\n{root_b64}\n"
    log_kid = va.c2sp_key_ids(origin, log_pub)[0]
    log_sig = _sign_ed25519(log_priv, body.encode(), tmpdir)
    log_line = f"\u2014 {origin} {base64.b64encode(log_kid + log_sig).decode()}"

    ts = int(time.time()) - 60
    wit_kid = va.c2sp_key_ids(wit_name, wit_pub)[0]
    cosig_msg = f"cosignature/v1\ntime {ts}\n{body}".encode()
    wit_sig = _sign_ed25519(wit_priv, cosig_msg, tmpdir)
    wit_line = (
        f"\u2014 {wit_name} "
        f"{base64.b64encode(wit_kid + struct.pack('>Q', ts) + wit_sig).decode()}"
    )
    return f"{body}\n{log_line}\n{wit_line}\n"


class VerifyAttestationsTests(unittest.TestCase):
    def test_vcek_extensions_and_strict_chain_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            chip_id = bytes(range(64))
            measurement = bytes([0xAB] * 48)
            wg_pk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            att_pk = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
            agent_sha = "1" * 64
            manifest = {
                "server_id": 1,
                "wg_public_key": wg_pk,
                "agent_sha256": agent_sha,
                "attestation_pubkey": att_pk,
                "sev_snp_report_data_version": 2,
                "amd_sev_snp": True,
                "sev_snp_generation": "Milan",
                "sev_snp_measurement": measurement.hex(),
                "sev_snp_chip_id_fp": hashlib.sha256(chip_id).hexdigest()[:16],
            }
            rd, rd_ver = va.compute_expected_report_data("maid_node", wg_pk, manifest=manifest)
            self.assertEqual(rd_ver, "v2")

            ark_fp, ark_pem, ask_pem, vcek_key, vcek_der = _build_amd_pki(tmp, chip_id=chip_id)
            vcek_pem = _openssl(["x509", "-inform", "DER", "-outform", "PEM"], vcek_der).decode()

            report_b64 = _build_signed_sev_snp_report(
                vcek_key,
                tmp,
                report_data=rd,
                chip_id=chip_id,
                measurement=measurement,
            )

            orig_arks = dict(va.ARK_FINGERPRINTS)
            try:
                va.ARK_FINGERPRINTS["Milan"] = ark_fp
                vcek_url = (
                    f"{va.KDS_BASE_URL}/Milan/{chip_id.hex()}"
                    "?blSPL=04&teeSPL=00&snpSPL=24&ucodeSPL=213"
                )
                cache = {"Milan": (ark_pem, ask_pem), vcek_url: (vcek_pem, vcek_der)}

                # Valid v2 report with pinned measurement passes.
                status = va.verify_sev_snp_report(
                    report_b64,
                    wg_pk,
                    measurement.hex(),
                    "Milan",
                    False,
                    cache,
                    kind="maid_node",
                    manifest=manifest,
                    pinned_measurements={measurement.hex()},
                    require_report_data_v2=True,
                )
                self.assertIn("verified via AMD KDS", status)
                self.assertIn("rd=v2", status)
                self.assertIn("measurement=pinned", status)

                # Unpinned measurement is clearly labeled unpinned(self-reported).
                status_unpinned = va.verify_sev_snp_report(
                    report_b64,
                    wg_pk,
                    measurement.hex(),
                    "Milan",
                    False,
                    cache,
                    kind="maid_node",
                    manifest=manifest,
                )
                self.assertIn("measurement=unpinned(self-reported)", status_unpinned)

                # Wrong pinned measurement fails closed.
                with self.assertRaisesRegex(ValueError, "allowlist"):
                    va.verify_sev_snp_report(
                        report_b64,
                        wg_pk,
                        measurement.hex(),
                        "Milan",
                        False,
                        cache,
                        kind="maid_node",
                        manifest=manifest,
                        pinned_measurements={"00" * 48},
                    )

                # Tampered agent_sha256 breaks v2 REPORT_DATA binding.
                bad_manifest = dict(manifest, agent_sha256="2" * 64)
                with self.assertRaisesRegex(ValueError, "REPORT_DATA mismatch"):
                    va.verify_sev_snp_report(
                        report_b64,
                        wg_pk,
                        measurement.hex(),
                        "Milan",
                        False,
                        cache,
                        kind="maid_node",
                        manifest=bad_manifest,
                    )

                # VCEK with wrong hwID fails extension verification.
                with tempfile.TemporaryDirectory() as tmp2:
                    _, _, _, _, wrong_hwid_der = _build_amd_pki(
                        tmp2, chip_id=bytes([0xFF] * 64)
                    )
                    with self.assertRaisesRegex(ValueError, "hwID"):
                        va.verify_vcek_extensions(wrong_hwid_der, chip_id, 4, 0, 24, 213)

                # VCEK with missing hwID fails extension verification.
                with tempfile.TemporaryDirectory() as tmp3:
                    _, _, _, _, missing_hwid_der = _build_amd_pki(
                        tmp3, chip_id=chip_id, omit_hwid=True
                    )
                    with self.assertRaisesRegex(ValueError, "hwID"):
                        va.verify_vcek_extensions(missing_hwid_der, chip_id, 4, 0, 24, 213)

                # VCEK with mismatched ucodeSPL fails extension verification.
                with self.assertRaisesRegex(ValueError, "ucodeSPL"):
                    va.verify_vcek_extensions(vcek_der, chip_id, 4, 0, 24, 214)

                # Unrelated rogue CA chain fails strict -no-CApath -no-CAstore verification.
                with tempfile.TemporaryDirectory() as tmp4:
                    _, rogue_ark, _, _, _ = _build_amd_pki(tmp4, chip_id=chip_id)
                    bad_cache = {"Milan": (rogue_ark, ask_pem), vcek_url: (vcek_pem, vcek_der)}
                    with self.assertRaises(ValueError):
                        va.verify_sev_snp_report(
                            report_b64,
                            wg_pk,
                            measurement.hex(),
                            "Milan",
                            False,
                            bad_cache,
                            kind="maid_node",
                            manifest=manifest,
                        )
            finally:
                va.ARK_FINGERPRINTS.clear()
                va.ARK_FINGERPRINTS.update(orig_arks)

    def test_sev_snp_policy_vmpl_signing_key_and_tcb_floors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            chip_id = bytes(range(1, 65))
            measurement = bytes([0x55] * 48)
            pk = "mta-public-key-b64"
            rd = hashlib.sha512(pk.encode()).digest()
            _, _, _, vcek_key, _ = _build_amd_pki(tmp, chip_id=chip_id)

            # POLICY.DEBUG == 1 rejected
            rep_debug = _build_signed_sev_snp_report(
                vcek_key, tmp, report_data=rd, chip_id=chip_id, measurement=measurement, policy=1 << 19
            )
            with self.assertRaisesRegex(ValueError, "DEBUG"):
                va.verify_sev_snp_report(rep_debug, pk, measurement.hex(), "Milan", True, {})

            # POLICY.MIGRATE_MA == 1 rejected
            rep_mig = _build_signed_sev_snp_report(
                vcek_key, tmp, report_data=rd, chip_id=chip_id, measurement=measurement, policy=1 << 18
            )
            with self.assertRaisesRegex(ValueError, "MIGRATE_MA"):
                va.verify_sev_snp_report(rep_mig, pk, measurement.hex(), "Milan", True, {})

            # VMPL != 0 rejected
            rep_vmpl = _build_signed_sev_snp_report(
                vcek_key, tmp, report_data=rd, chip_id=chip_id, measurement=measurement, vmpl=1
            )
            with self.assertRaisesRegex(ValueError, "VMPL"):
                va.verify_sev_snp_report(rep_vmpl, pk, measurement.hex(), "Milan", True, {})

            # FLAGS.SIGNING_KEY != 0 (VLEK) rejected
            rep_vlek = _build_signed_sev_snp_report(
                vcek_key, tmp, report_data=rd, chip_id=chip_id, measurement=measurement, flags=1 << 2
            )
            with self.assertRaisesRegex(ValueError, "SIGNING_KEY"):
                va.verify_sev_snp_report(rep_vlek, pk, measurement.hex(), "Milan", True, {})

            # TCB SPL below Milan CVE-2024-56161 floor rejected (ucode_spl=212 < 213, bl_spl=3 < 4, snp_spl=22 < 24)
            rep_old_tcb = _build_signed_sev_snp_report(
                vcek_key, tmp, report_data=rd, chip_id=chip_id, measurement=measurement, ucode_spl=212
            )
            with self.assertRaisesRegex(ValueError, "ucode_spl"):
                va.verify_sev_snp_report(rep_old_tcb, pk, measurement.hex(), "Milan", True, {})

            rep_old_milan_bl = _build_signed_sev_snp_report(
                vcek_key,
                tmp,
                report_data=rd,
                chip_id=chip_id,
                measurement=measurement,
                bl_spl=3,
                snp_spl=24,
                ucode_spl=213,
            )
            with self.assertRaisesRegex(ValueError, "bl_spl"):
                va.verify_sev_snp_report(rep_old_milan_bl, pk, measurement.hex(), "Milan", True, {})

            rep_old_milan_snp = _build_signed_sev_snp_report(
                vcek_key,
                tmp,
                report_data=rd,
                chip_id=chip_id,
                measurement=measurement,
                bl_spl=4,
                snp_spl=22,
                ucode_spl=213,
            )
            with self.assertRaisesRegex(ValueError, "snp_spl"):
                va.verify_sev_snp_report(
                    rep_old_milan_snp, pk, measurement.hex(), "Milan", True, {}
                )

            # Genoa floor enforced too (bl_spl=9 < 10, snp_spl=22 < 24, ucode_spl=72 < 84)
            rep_old_genoa = _build_signed_sev_snp_report(
                vcek_key,
                tmp,
                report_data=rd,
                chip_id=chip_id,
                measurement=measurement,
                bl_spl=9,
                snp_spl=24,
                ucode_spl=84,
            )
            with self.assertRaisesRegex(ValueError, "bl_spl"):
                va.verify_sev_snp_report(rep_old_genoa, pk, measurement.hex(), "Genoa", True, {})

            rep_old_genoa_ucode = _build_signed_sev_snp_report(
                vcek_key,
                tmp,
                report_data=rd,
                chip_id=chip_id,
                measurement=measurement,
                bl_spl=10,
                snp_spl=24,
                ucode_spl=72,
            )
            with self.assertRaisesRegex(ValueError, "ucode_spl"):
                va.verify_sev_snp_report(
                    rep_old_genoa_ucode, pk, measurement.hex(), "Genoa", True, {}
                )

            # Turin floor matches sev_snp.ex (4, 0, 4, 16)
            with self.assertRaisesRegex(ValueError, "bl_spl"):
                va.enforce_tcb_spl_floors("Turin", 3, 0, 4, 16)
            with self.assertRaisesRegex(ValueError, "ucode_spl"):
                va.enforce_tcb_spl_floors("Turin", 4, 0, 4, 15)
            va.enforce_tcb_spl_floors("Turin", 4, 0, 4, 16)

    def test_checkpoint_c2sp_ed25519_signatures_and_witness_quorum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            origin = "elektrine.com/kt/v1"
            log_priv, log_pub = _gen_ed25519_keypair(tmp, "log")
            wit_priv, wit_pub = _gen_ed25519_keypair(tmp, "wit")
            _, wrong_pub = _gen_ed25519_keypair(tmp, "wrong")

            root_b64 = base64.b64encode(b"\x11" * 32).decode()
            body = f"{origin}\n42\n{root_b64}\n"
            log_kid = va.c2sp_key_ids(origin, log_pub)[0]
            log_sig = _sign_ed25519(log_priv, body.encode(), tmp)
            log_line = f"\u2014 {origin} {base64.b64encode(log_kid + log_sig).decode()}"

            ts = int(time.time()) - 60
            wit_name = "witness-bg.elektrine.com"
            wit_kid = va.c2sp_key_ids(wit_name, wit_pub)[0]
            cosig_msg = f"cosignature/v1\ntime {ts}\n{body}".encode()
            wit_sig = _sign_ed25519(wit_priv, cosig_msg, tmp)
            wit_line = (
                f"\u2014 {wit_name} "
                f"{base64.b64encode(wit_kid + struct.pack('>Q', ts) + wit_sig).decode()}"
            )

            note = f"{body}\n{log_line}\n{wit_line}\n"
            cp = va.parse_checkpoint(note)
            verified_wits = va.verify_checkpoint_signatures(
                cp,
                expected_origin=origin,
                log_pubkey32=log_pub,
                witness_pubkeys={wit_name: wit_pub},
                witness_quorum=1,
            )
            self.assertEqual(verified_wits, [wit_name])

            # Wrong pinned log key fails
            with self.assertRaisesRegex(ValueError, "pinned log key"):
                va.verify_checkpoint_signatures(cp, expected_origin=origin, log_pubkey32=wrong_pub)

            # Tampered root fails signature verification
            tampered_note = note.replace(root_b64, base64.b64encode(b"\x22" * 32).decode())
            tampered_cp = va.parse_checkpoint(tampered_note)
            with self.assertRaisesRegex(ValueError, "pinned log key"):
                va.verify_checkpoint_signatures(
                    tampered_cp, expected_origin=origin, log_pubkey32=log_pub
                )

            # Unmet witness quorum fails
            with self.assertRaisesRegex(ValueError, "quorum"):
                va.verify_checkpoint_signatures(
                    cp,
                    expected_origin=origin,
                    log_pubkey32=log_pub,
                    witness_pubkeys={wit_name: wit_pub},
                    witness_quorum=2,
                )

    def test_rfc6962_consistency_proof_verification(self) -> None:
        leaves = [va.kt_leaf_hash(f"leaf-{i}".encode()) for i in range(7)]
        roots = {n: _merkle_root(leaves[:n]) for n in range(0, 8)}

        for old_n in range(0, 8):
            for new_n in range(old_n, 8):
                if old_n == 0 or old_n == new_n:
                    proof_b64 = []
                else:
                    proof_b64 = [
                        base64.b64encode(h).decode()
                        for h in _subproof(old_n, leaves[:new_n], True)
                    ]
                va.verify_consistency_proof(old_n, new_n, roots[old_n], roots[new_n], proof_b64)

        # Forged new_root with real proof from 3 -> 7 must fail
        proof_3_7 = [base64.b64encode(h).decode() for h in _subproof(3, leaves[:7], True)]
        with self.assertRaises(ValueError):
            va.verify_consistency_proof(3, 7, roots[3], b"\x99" * 32, proof_3_7)

        # old_size == 0 with non-empty root must fail
        with self.assertRaises(ValueError):
            va.verify_consistency_proof(0, 5, b"\x99" * 32, roots[5], [])

    def test_manifest_field_binding_and_embedded_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv, pub = _gen_ed25519_keypair(tmp, "maid")
            pub_b64 = base64.b64encode(pub).decode()
            wg_pk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
            sha = "a" * 64
            manifest = {
                "agent_sha256": sha,
                "amd_sev_snp": True,
                "boot_digest": "sha256:" + "b" * 64,
                "boot_id": "boot-1",
                "kernel_release": "6.12.0",
                "ram_only_verified": True,
                "server_id": 7,
                "sev_snp_chip_id_fp": "0123456789abcdef",
                "sev_snp_generation": "Milan",
                "sev_snp_measurement": "c" * 96,
                "version": "maid-ram-attest-v1",
                "wg_public_key": wg_pk,
            }
            lines = [manifest["version"]]
            for k in sorted(manifest):
                if k == "version":
                    continue
                v = manifest[k]
                lines.append(f"{k}={'true' if v is True else 'false' if v is False else v}")
            sig = _sign_ed25519(priv, ("\n".join(lines) + "\n").encode(), tmp)
            manifest["attestation_pubkey"] = pub_b64
            manifest["signature"] = base64.b64encode(sig).decode()

            entry = {
                "kind": "maid_node",
                "subject": "node-7",
                "kt_address": "_maid-node-7@elektrine.internal",
                "version": "maid-ram-attest-v1",
                "boot_id": "boot-1",
                "boot_digest": "sha256:" + "b" * 64,
                "kernel_release": "6.12.0",
                "binary_sha256": sha,
                "public_key": wg_pk,
                "ram_only_verified": True,
                "amd_sev_snp": True,
                "sev_snp_generation": "Milan",
                "sev_snp_measurement": "c" * 96,
                "sev_snp_chip_id_fp": "0123456789abcdef",
                "manifest_json": json.dumps(manifest),
            }
            parsed = va.verify_manifest_bindings(entry)
            self.assertEqual(parsed["server_id"], 7)

            # Swapping entry public_key without changing manifest_json must fail
            bad_entry = dict(entry, public_key="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
            with self.assertRaisesRegex(ValueError, "wg_public_key"):
                va.verify_manifest_bindings(bad_entry)

            # Swapping entry sev_snp_measurement must fail
            bad_meas = dict(entry, sev_snp_measurement="d" * 96)
            with self.assertRaisesRegex(ValueError, "sev_snp_measurement"):
                va.verify_manifest_bindings(bad_meas)

            # Tampered embedded signature must fail
            bad_sig_manifest = dict(manifest, signature=base64.b64encode(b"\x00" * 64).decode())
            bad_sig_entry = dict(entry, manifest_json=json.dumps(bad_sig_manifest))
            with self.assertRaisesRegex(ValueError, "signature"):
                va.verify_manifest_bindings(bad_sig_entry)

    def test_fetch_bytes_enforces_https_no_redirects_and_size_cap(self) -> None:
        with self.assertRaisesRegex(ValueError, "non-HTTPS"):
            va.fetch_bytes("http://example.com/api/kt/checkpoint")
        with self.assertRaisesRegex(ValueError, "non-HTTPS"):
            va.fetch_bytes("file:///etc/passwd")
        with self.assertRaisesRegex(ValueError, "loopback"):
            va.fetch_bytes("http://example.com/api", allow_insecure_http=True)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1/ok")
                    self.end_headers()
                elif self.path == "/big":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    self.wfile.write(b"X" * 2048)
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"ok")

            def log_message(self, format, *args):  # noqa: A002
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            self.assertEqual(
                va.fetch_bytes(f"http://127.0.0.1:{port}/ok", allow_insecure_http=True),
                b"ok",
            )
            with self.assertRaisesRegex(ValueError, "redirect"):
                va.fetch_bytes(f"http://127.0.0.1:{port}/redirect", allow_insecure_http=True)
            with self.assertRaisesRegex(ValueError, "exceeds limit"):
                va.fetch_bytes(
                    f"http://127.0.0.1:{port}/big",
                    allow_insecure_http=True,
                    max_bytes=1024,
                )
        finally:
            server.shutdown()
            server.server_close()

    def test_rejects_unsigned_kt_head_extension_and_verifies_v2_maid_sev_snp_end_to_end(
        self,
    ) -> None:
        import urllib.parse

        with tempfile.TemporaryDirectory() as tmp:
            origin = "elektrine.com/kt/v1"
            wit_name = "witness-bg.elektrine.com"
            log_priv, log_pub = _gen_ed25519_keypair(tmp, "kt_log")
            wit_priv, wit_pub = _gen_ed25519_keypair(tmp, "kt_wit")

            # Build two legitimate v2 Maid SEV-SNP entries (positions 0 and 1) and one forged
            # entry (position 2) appended beyond the signed/witnessed checkpoint of size 2.
            entries_by_pos: dict[int, dict] = {}
            leaves: list[bytes] = []
            leaf_hashes: list[bytes] = []

            for pos in range(3):
                chip_id = bytes([(pos + 1) & 0xFF] * 64)
                measurement = bytes([0xA0 + pos] * 48)
                wg_pk = base64.b64encode(bytes([0x10 + pos] * 32)).decode()
                att_pk = base64.b64encode(bytes([0x20 + pos] * 32)).decode()
                agent_sha = f"{pos + 1:x}" * 64
                server_id = pos + 1
                kt_addr = f"_maid-node-{server_id}@elektrine.internal"

                manifest = {
                    "agent_sha256": agent_sha,
                    "amd_sev_snp": True,
                    "attestation_pubkey": att_pk,
                    "boot_digest": "sha256:" + ("b" * 64),
                    "boot_id": f"boot-{pos}",
                    "booted_at": "2026-12-03T00:00:00Z",
                    "kernel_release": "6.12.0",
                    "ram_only_verified": True,
                    "server_id": server_id,
                    "sev_snp_chip_id_fp": hashlib.sha256(chip_id).hexdigest()[:16],
                    "sev_snp_generation": "Milan",
                    "sev_snp_measurement": measurement.hex(),
                    "sev_snp_report_data_version": 2,
                    "version": "maid-ram-attest-v1",
                    "wg_public_key": wg_pk,
                }
                rd, rd_ver = va.compute_expected_report_data("maid_node", wg_pk, manifest=manifest)
                self.assertEqual(rd_ver, "v2")
                _, _, _, vcek_key, _ = _build_amd_pki(tmp, chip_id=chip_id)
                report_b64 = _build_signed_sev_snp_report(
                    vcek_key, tmp, report_data=rd, chip_id=chip_id, measurement=measurement
                )

                manifest_json = json.dumps(manifest, sort_keys=True)
                manifest_bytes = manifest_json.encode("utf-8")
                manifest_fp = f"manifest:{va.sha256(manifest_bytes).hex()}"
                leaf = _make_kt_leaf(kt_addr, manifest_bytes)
                leaves.append(leaf)
                leaf_hashes.append(va.kt_leaf_hash(leaf))

                entries_by_pos[pos] = {
                    "kt_position": pos,
                    "kt_address": kt_addr,
                    "kind": "maid_node",
                    "subject": f"node-{server_id}",
                    "version": "maid-ram-attest-v1",
                    "boot_id": f"boot-{pos}",
                    "boot_digest": "sha256:" + ("b" * 64),
                    "kernel_release": "6.12.0",
                    "binary_sha256": agent_sha,
                    "public_key": wg_pk,
                    "attestation_pubkey": att_pk,
                    "ram_only_verified": True,
                    "amd_sev_snp": True,
                    "sev_snp_generation": "Milan",
                    "sev_snp_measurement": measurement.hex(),
                    "sev_snp_chip_id_fp": hashlib.sha256(chip_id).hexdigest()[:16],
                    "sev_snp_report_data_version": 2,
                    "sev_snp_report": report_b64,
                    "manifest_fingerprint": manifest_fp,
                    "manifest_json": manifest_json,
                }

            # Signed + witnessed checkpoint covers strictly N = 2 entries (positions 0 and 1).
            root_1 = _merkle_root(leaf_hashes[:1])
            root_2 = _merkle_root(leaf_hashes[:2])
            root_3 = _merkle_root(leaf_hashes[:3])
            checkpoint_n2 = _build_signed_checkpoint(
                tmp, origin, 2, root_2, log_priv, log_pub, wit_name, wit_priv, wit_pub
            )

            mode = {"scenario": "unsigned_extension"}
            requested_proof_sizes: list[int] = []

            class MockKTServer(http.server.BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802
                    parsed = urllib.parse.urlparse(self.path)
                    qs = urllib.parse.parse_qs(parsed.query)
                    if parsed.path == "/api/kt/checkpoint":
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(checkpoint_n2.encode("utf-8"))
                    elif parsed.path == "/api/attestations/log":
                        if mode["scenario"] == "unsigned_extension":
                            # Attacker extends unsigned kt_head from N=2 -> N+1=3 with forged entry #2
                            payload = {
                                "kt_head": {
                                    "size": 3,
                                    "root": base64.b64encode(root_3).decode(),
                                },
                                "entries": [entries_by_pos[2], entries_by_pos[1], entries_by_pos[0]],
                            }
                        elif mode["scenario"] == "out_of_bounds_entry":
                            # kt_head matches checkpoint size 2, but attacker slips entry at pos=2
                            payload = {
                                "kt_head": {
                                    "size": 2,
                                    "root": base64.b64encode(root_2).decode(),
                                },
                                "entries": [entries_by_pos[2]],
                            }
                        elif mode["scenario"] == "lagging_head":
                            # kt_head lags at size 1 behind signed checkpoint size 2
                            payload = {
                                "kt_head": {
                                    "size": 1,
                                    "root": base64.b64encode(root_1).decode(),
                                },
                                "entries": [entries_by_pos[0]],
                            }
                        else:
                            # Exact match at size 2 with valid v2 SEV-SNP entries
                            payload = {
                                "kt_head": {
                                    "size": 2,
                                    "root": base64.b64encode(root_2).decode(),
                                },
                                "entries": [entries_by_pos[0], entries_by_pos[1]],
                            }
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps(payload).encode("utf-8"))
                    elif parsed.path == "/api/kt/consistency":
                        old_s = int(qs["old_size"][0])
                        new_s = int(qs["new_size"][0])
                        proof = [
                            base64.b64encode(h).decode()
                            for h in _subproof(old_s, leaf_hashes[:new_s], True)
                        ]
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"proof": proof}).encode("utf-8"))
                    elif parsed.path == "/api/kt/proof":
                        addr = qs["address"][0]
                        size = int(qs["size"][0])
                        requested_proof_sizes.append(size)
                        pos = next(
                            p for p, e in entries_by_pos.items() if e["kt_address"] == addr
                        )
                        path = [
                            base64.b64encode(h).decode()
                            for h in _inclusion_path(pos, leaf_hashes[:size])
                        ]
                        resp = {
                            "position": pos,
                            "leaf": base64.b64encode(leaves[pos]).decode(),
                            "path": path,
                        }
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps(resp).encode("utf-8"))
                    else:
                        self.send_response(404)
                        self.end_headers()

                def log_message(self, format, *args):  # noqa: A002
                    pass

            server = http.server.HTTPServer(("127.0.0.1", 0), MockKTServer)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base_argv = [
                "--base-url",
                f"http://127.0.0.1:{port}",
                "--allow-insecure-http",
                "--skip-amd-kds",
                "--kt-origin",
                origin,
                "--kt-pubkey",
                base64.b64encode(log_pub).decode(),
                "--witness",
                f"{wit_name}={base64.b64encode(wit_pub).decode()}",
                "--witness-quorum",
                "1",
                "--require-report-data-v2",
            ]
            try:
                # 1. Forged unsigned kt_head extending checkpoint N=2 -> N+1=3 MUST be rejected!
                mode["scenario"] = "unsigned_extension"
                self.assertEqual(va.main(base_argv), 1)

                # 2. Entry with kt_position >= checkpoint["size"] MUST be rejected!
                mode["scenario"] = "out_of_bounds_entry"
                self.assertEqual(va.main(base_argv), 1)

                # 3. Valid exact-match v2 Maid SEV-SNP entries pass with --require-report-data-v2!
                requested_proof_sizes.clear()
                mode["scenario"] = "exact"
                self.assertEqual(va.main(base_argv), 0)
                self.assertEqual(requested_proof_sizes, [2, 2])

                # 4. Lagging kt_head (1 < checkpoint 2) proves prefix consistency and anchors
                # inclusion proof strictly to signed checkpoint size=2!
                requested_proof_sizes.clear()
                mode["scenario"] = "lagging_head"
                self.assertEqual(va.main(base_argv), 0)
                self.assertEqual(requested_proof_sizes, [2])

                # 5. Tampered entry attestation_pubkey or sev_snp_report_data_version is rejected.
                bad_att_pk = dict(entries_by_pos[0], attestation_pubkey="Z" * 44)
                with self.assertRaisesRegex(ValueError, "attestation_pubkey"):
                    va.verify_manifest_bindings(bad_att_pk)
                bad_rd_ver = dict(entries_by_pos[0], sev_snp_report_data_version=1)
                with self.assertRaisesRegex(ValueError, "sev_snp_report_data_version"):
                    va.verify_manifest_bindings(bad_rd_ver)
            finally:
                server.shutdown()
                server.server_close()

    def test_mta_v2_report_data_and_committed_launch_tcb_floors(self) -> None:
        pub = base64.b64encode(b"\x11" * 32).decode("ascii")
        seal_sha = "a" * 64
        in_manifest = {
            "hostname": "mx.elektrine.com",
            "role": "primary",
            "boot_id": "boot-in-1",
            "sev_snp_report_data_version": "v2",
        }
        in_rd, in_ver = va.compute_expected_report_data("mta_relay", pub, manifest=in_manifest)
        self.assertEqual(in_ver, "v2")
        self.assertEqual(
            in_rd,
            hashlib.sha512(
                b"mta-inbound-sev-snp-v2\x00"
                + pub.encode()
                + b"\x00mx.elektrine.com\x00primary\x00boot-in-1"
            ).digest(),
        )

        out_manifest = {
            "hostname": "mx.elektrine.com",
            "role": "primary",
            "boot_id": "boot-out-1",
            "seal_key_sha256": seal_sha,
            "sev_snp_report_data_version": "v2",
        }
        out_rd, out_ver = va.compute_expected_report_data(
            "mta_outbound_relay", pub, manifest=out_manifest
        )
        self.assertEqual(out_ver, "v2")
        self.assertEqual(
            out_rd,
            hashlib.sha512(
                b"mta-outbound-sev-snp-v2\x00"
                + pub.encode()
                + b"\x00mx.elektrine.com\x00primary\x00boot-out-1\x00"
                + seal_sha.encode()
            ).digest(),
        )

        # Normalized string "v2" in manifest matches integer 2 in entry.
        self.assertEqual(va._normalize_rd_version("v2"), 2)
        self.assertEqual(va._normalize_rd_version(2), 2)

        # Committed / launch TCB below floor is rejected even when reported_tcb passes.
        measurement = b"\x55" * 48
        chip_id = b"\x66" * 64
        raw = bytearray(va.SEV_REPORT_BYTES)
        struct.pack_into("<I", raw, 0, 2)
        struct.pack_into("<Q", raw, 8, 0x30000)
        struct.pack_into("<I", raw, 0x30, 0)
        struct.pack_into("<I", raw, 0x34, va.SIG_ALGO_ECDSA_P384_SHA384)
        struct.pack_into("<I", raw, 0x48, 0)
        raw[0x50:0x90] = in_rd
        raw[0x90:0xC0] = measurement
        raw[0x180] = 4
        raw[0x181] = 0
        raw[0x186] = 29
        raw[0x187] = 222
        raw[0x1A0:0x1E0] = chip_id

        # Safe report passes when skip_kds=True
        ok_status = va.verify_sev_snp_report(
            base64.b64encode(bytes(raw)).decode("ascii"),
            pub,
            measurement.hex(),
            "Milan",
            True,
            {},
            kind="mta_relay",
            manifest=in_manifest,
        )
        self.assertIn("rd=v2", ok_status)

        # Set committed_tcb (0x1E0..0x1E8) to vulnerable Milan ucode=209
        raw[0x1E0] = 4
        raw[0x1E1] = 0
        raw[0x1E6] = 24
        raw[0x1E7] = 209
        bad_committed = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaisesRegex(ValueError, "below minimum patched floor"):
            va.verify_sev_snp_report(
                bad_committed,
                pub,
                measurement.hex(),
                "Milan",
                True,
                {},
                kind="mta_relay",
                manifest=in_manifest,
            )

        # Fix committed_tcb to patched Milan, set launch_tcb (0x1F0..0x1F8) below floor -> must reject!
        raw[0x1E7] = 213
        raw[0x1F0] = 4
        raw[0x1F1] = 0
        raw[0x1F6] = 23  # below 24
        raw[0x1F7] = 213
        bad_launch = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaisesRegex(ValueError, "below minimum patched floor"):
            va.verify_sev_snp_report(
                bad_launch,
                pub,
                measurement.hex(),
                "Milan",
                True,
                {},
                kind="mta_relay",
                manifest=in_manifest,
            )

        # Servury Milan hypervisor pins reported_tcb.snp_spl=23 while committed_tcb & launch_tcb >= 24 -> passes!
        raw[0x186] = 23
        raw[0x1F6] = 24
        servury_ok = va.verify_sev_snp_report(
            base64.b64encode(bytes(raw)).decode("ascii"),
            pub,
            measurement.hex(),
            "Milan",
            True,
            {},
            kind="mta_relay",
            manifest={k: v for k, v in in_manifest.items() if k != "sev_snp_report_data_version"},
        )
        self.assertIn("rd=v2", servury_ok)

    def test_edge_node_and_mta_outbound_manifest_and_report_data(self) -> None:
        pub = base64.b64encode(b"\x33" * 32).decode("ascii")
        bin_sha = "a" * 64
        ech_sha = "b" * 64
        ohttp_sha = "c" * 64
        spki_sha = "d" * 64

        edge_manifest_v3 = {
            "version": "edge-ram-attest-v1",
            "site_name": "edge-bg-1",
            "public_key": pub,
            "boot_id": "edge-boot-1",
            "boot_digest": "deadbeef01020304",
            "kernel_release": "6.12.0-elektrine",
            "binary_sha256": bin_sha,
            "ech_sha256": ech_sha,
            "ohttp_sha256": ohttp_sha,
            "tls_spki_sha256": spki_sha,
            "ram_only_verified": True,
            "amd_sev_snp": True,
            "sev_snp_report_data_version": 3,
        }
        edge_entry = {
            "kind": "edge_node",
            "subject": "edge-bg-1",
            "kt_address": "_edge-edge-bg-1@elektrine.internal",
            "public_key": pub,
            "binary_sha256": bin_sha,
            "version": "edge-ram-attest-v1",
            "boot_id": "edge-boot-1",
            "boot_digest": "deadbeef01020304",
            "kernel_release": "6.12.0-elektrine",
            "ram_only_verified": True,
            "amd_sev_snp": True,
            "sev_snp_report_data_version": 3,
            "manifest_json": json.dumps(edge_manifest_v3),
        }
        parsed_edge = va.verify_manifest_bindings(edge_entry)
        self.assertEqual(parsed_edge["site_name"], "edge-bg-1")

        rd_v3, ver_v3 = va.compute_expected_report_data("edge_node", pub, manifest=edge_manifest_v3)
        self.assertEqual(ver_v3, "v3")
        self.assertEqual(
            rd_v3,
            hashlib.sha512(
                b"elektrine-edge-sev-snp-v3\x00"
                + pub.encode()
                + b"\x00edge-bg-1\x00edge-boot-1\x00"
                + ech_sha.encode()
                + b"\x00"
                + ohttp_sha.encode()
                + b"\x00"
                + spki_sha.encode()
            ).digest(),
        )

        edge_manifest_v2 = dict(edge_manifest_v3, sev_snp_report_data_version=2)
        edge_manifest_v2.pop("tls_spki_sha256")
        rd_v2, ver_v2 = va.compute_expected_report_data("edge_node", pub, manifest=edge_manifest_v2)
        self.assertEqual(ver_v2, "v2")
        self.assertEqual(
            rd_v2,
            hashlib.sha512(
                b"elektrine-edge-sev-snp-v2\x00"
                + pub.encode()
                + b"\x00edge-bg-1\x00edge-boot-1\x00"
                + ech_sha.encode()
                + b"\x00"
                + ohttp_sha.encode()
            ).digest(),
        )

        out_manifest = {
            "version": "mta-outbound-attest-v1",
            "hostname": "mx.elektrine.com",
            "public_key": pub,
            "binary_sha256": bin_sha,
            "boot_id": "mx-out-1",
            "boot_digest": "abcd1234",
            "kernel_release": "6.12.0",
            "ram_only_verified": True,
        }
        out_entry = {
            "kind": "mta_outbound_relay",
            "subject": "mx.elektrine.com",
            "public_key": pub,
            "binary_sha256": bin_sha,
            "manifest_json": json.dumps(out_manifest),
        }
        self.assertEqual(va.verify_manifest_bindings(out_entry)["hostname"], "mx.elektrine.com")

    def test_latest_sorts_by_kt_position_descending_and_fails_closed_on_missing_sev(self) -> None:
        import urllib.parse

        # 1. Unit check: _select_latest_entries picks highest integer kt_position
        #    even when an untrusted server puts an older entry first.
        reordered = [
            {"kind": "maid_node", "subject": "node-1", "kt_position": 2, "tag": "old"},
            {"kind": "maid_node", "subject": "node-1", "kt_position": 9, "tag": "new"},
            {"kind": "maid_node", "subject": "node-1", "kt_position": 5, "tag": "mid"},
        ]
        selected = va._select_latest_entries(reordered)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]["kt_position"], 9)
        self.assertEqual(selected[0]["tag"], "new")

        # 2. End-to-end CLI checks against a local mock KT server:
        #    (a) non-SEV entry with --expected-measurement or --require-report-data-v2 fails closed
        #    (b) reordered entries where older benign entry precedes newer rogue entry fails closed
        with tempfile.TemporaryDirectory() as tmp:
            log_priv, log_pub = _gen_ed25519_keypair(tmp, "kt_log_h20")
            wit_priv, wit_pub = _gen_ed25519_keypair(tmp, "kt_wit_h20")
            origin = "elektrine.example/kt/test-h20"
            wit_name = "test-witness-h20"

            def _make_entry(
                pos: int, subject: str, server_id: int, *, with_sev: bool, meas_byte: int
            ) -> tuple[dict, bytes]:
                chip_id = bytes([0x44] * 64)
                measurement = bytes([meas_byte] * 48)
                wg_pk = base64.b64encode(bytes([0x50 + pos] * 32)).decode()
                att_pk = base64.b64encode(bytes([0x60 + pos] * 32)).decode()
                agent_sha = f"{pos + 1:x}" * 64
                kt_addr = f"_maid-node-{server_id}@elektrine.internal"

                manifest: dict = {
                    "agent_sha256": agent_sha,
                    "amd_sev_snp": with_sev,
                    "attestation_pubkey": att_pk,
                    "boot_digest": "sha256:" + ("c" * 64),
                    "boot_id": f"boot-h20-{pos}",
                    "booted_at": "2026-12-03T00:00:00Z",
                    "kernel_release": "6.12.0",
                    "ram_only_verified": True,
                    "server_id": server_id,
                    "version": "maid-ram-attest-v1",
                    "wg_public_key": wg_pk,
                }
                report_b64 = None
                if with_sev:
                    manifest.update(
                        {
                            "sev_snp_chip_id_fp": hashlib.sha256(chip_id).hexdigest()[:16],
                            "sev_snp_generation": "Milan",
                            "sev_snp_measurement": measurement.hex(),
                            "sev_snp_report_data_version": 2,
                        }
                    )
                    rd, _ = va.compute_expected_report_data("maid_node", wg_pk, manifest=manifest)
                    _, _, _, vcek_key, _ = _build_amd_pki(tmp, chip_id=chip_id)
                    report_b64 = _build_signed_sev_snp_report(
                        vcek_key, tmp, report_data=rd, chip_id=chip_id, measurement=measurement
                    )

                manifest_json = json.dumps(manifest, sort_keys=True)
                manifest_bytes = manifest_json.encode("utf-8")
                manifest_fp = f"manifest:{va.sha256(manifest_bytes).hex()}"
                leaf = _make_kt_leaf(kt_addr, manifest_bytes)
                entry: dict = {
                    "kt_position": pos,
                    "kt_address": kt_addr,
                    "kind": "maid_node",
                    "subject": subject,
                    "version": "maid-ram-attest-v1",
                    "boot_id": f"boot-h20-{pos}",
                    "boot_digest": "sha256:" + ("c" * 64),
                    "kernel_release": "6.12.0",
                    "binary_sha256": agent_sha,
                    "public_key": wg_pk,
                    "attestation_pubkey": att_pk,
                    "ram_only_verified": True,
                    "amd_sev_snp": with_sev,
                    "manifest_fingerprint": manifest_fp,
                    "manifest_json": manifest_json,
                }
                if with_sev:
                    entry.update(
                        {
                            "sev_snp_generation": "Milan",
                            "sev_snp_measurement": measurement.hex(),
                            "sev_snp_chip_id_fp": hashlib.sha256(chip_id).hexdigest()[:16],
                            "sev_snp_report_data_version": 2,
                            "sev_snp_report": report_b64,
                        }
                    )
                return entry, leaf

            good_meas = bytes([0xAA] * 48).hex()
            # pos 0: valid SEV-SNP entry matching good_meas
            # pos 1: newer rogue SEV-SNP entry for SAME subject with wrong measurement (0xBB)
            # pos 2: non-SEV entry (amd_sev_snp=false, no sev_snp_report)
            e0, l0 = _make_entry(0, "node-1", 1, with_sev=True, meas_byte=0xAA)
            e1, l1 = _make_entry(1, "node-1", 1, with_sev=True, meas_byte=0xBB)
            e2, l2 = _make_entry(2, "node-nosev", 2, with_sev=False, meas_byte=0xCC)

            leaves = [l0, l1, l2]
            leaf_hashes = [va.kt_leaf_hash(l) for l in leaves]
            root_3 = _merkle_root(leaf_hashes)
            checkpoint_n3 = _build_signed_checkpoint(
                tmp, origin, 3, root_3, log_priv, log_pub, wit_name, wit_priv, wit_pub
            )
            scenario = {"entries": [e2]}

            class MockH20Server(http.server.BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802
                    parsed = urllib.parse.urlparse(self.path)
                    qs = urllib.parse.parse_qs(parsed.query)
                    if parsed.path == "/api/kt/checkpoint":
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(checkpoint_n3.encode("utf-8"))
                    elif parsed.path == "/api/attestations/log":
                        body = json.dumps(
                            {
                                "kt_head": {
                                    "size": 3,
                                    "root": base64.b64encode(root_3).decode(),
                                },
                                "entries": scenario["entries"],
                            }
                        ).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)
                    elif parsed.path == "/api/kt/proof":
                        addr = qs["address"][0]
                        fp = qs["fingerprint"][0]
                        idx = next(
                            i
                            for i, e in enumerate([e0, e1, e2])
                            if e["kt_address"] == addr and e["manifest_fingerprint"] == fp
                        )
                        path = [
                            base64.b64encode(h).decode()
                            for h in _inclusion_path(idx, leaf_hashes)
                        ]
                        body = json.dumps(
                            {
                                "position": idx,
                                "leaf": base64.b64encode(leaves[idx]).decode(),
                                "path": path,
                            }
                        ).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        self.send_response(404)
                        self.end_headers()

                def log_message(self, format, *args):  # noqa: A002
                    return

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockH20Server)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                base_args = [
                    "--base-url",
                    f"http://127.0.0.1:{port}",
                    "--allow-insecure-http",
                    "--skip-amd-kds",
                    "--kt-origin",
                    origin,
                    "--kt-pubkey",
                    base64.b64encode(log_pub).decode(),
                    "--witness",
                    f"{wit_name}={base64.b64encode(wit_pub).decode()}",
                    "--witness-quorum",
                    "1",
                ]
                # Case A: non-SEV entry MUST fail when --expected-measurement is set
                scenario["entries"] = [e2]
                rc = va.main(base_args + ["--expected-measurement", good_meas])
                self.assertEqual(rc, 1)

                # Case B: non-SEV entry MUST fail when --require-report-data-v2 is set
                rc = va.main(base_args + ["--require-report-data-v2"])
                self.assertEqual(rc, 1)

                # Case C: reordered entries (older good pos=0 BEFORE newer rogue pos=1)
                # MUST select pos=1 (highest kt_position) and FAIL measurement check
                scenario["entries"] = [e0, e1]
                rc = va.main(base_args + ["--latest", "--expected-measurement", good_meas])
                self.assertEqual(rc, 1)

                # Sanity: when only good pos=0 is present, verification succeeds
                scenario["entries"] = [e0]
                rc = va.main(
                    base_args
                    + ["--latest", "--expected-measurement", good_meas, "--require-report-data-v2"]
                )
                self.assertEqual(rc, 0)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
