"""Tests for Module 7 (Upgrade #4): Production Quantum-Safe AES-256-GCM Vault."""

import base64

from fastapi.testclient import TestClient
import pytest

from backend.main import app
from backend.quantum.aes_gcm_grover import decrypt_eoe1_aes_gcm, run_aes_gcm_grover_attack
from backend.quantum.quantum_safe_vault import (
    evaluate_post_quantum_strength,
    generate_qrng_256bit_key,
    generate_quantum_passphrase,
    parse_obv1_token,
    vault_decrypt,
    vault_encrypt,
    vault_inspect_token,
    vault_tamper_ciphertext,
)

client = TestClient(app)


def test_qrng_256bit_key_and_passphrase_generation():
    k1 = generate_qrng_256bit_key(seed=42)
    k2 = generate_qrng_256bit_key(seed=42)

    assert k1["key_bits"] == 256
    assert len(k1["key_hex"]) == 64
    assert len(bytes.fromhex(k1["key_hex"])) == 32
    assert len(k1["key_b64url"]) == 43
    # Hybrid OS CSPRNG whitening ensures fresh cryptographic keys even if Aer seed matches
    assert k1["key_hex"] != k2["key_hex"]
    assert k1["entropy_audit"]["total_bits"] == 256
    assert k1["security_audit"]["classical_entropy_bits"] == 256.0
    assert k1["security_audit"]["grover_effective_bits"] == 128.0
    assert k1["security_audit"]["security_tier"] == "POST-QUANTUM SAFE"
    assert k1["circuit"]["num_qubits"] == 8
    assert "OPENQASM 2.0;" in k1["circuit"]["qasm"]

    # Passphrase generation across all 3 quantum styles
    pw_b64 = generate_quantum_passphrase("base64_256")
    pw_mix = generate_quantum_passphrase("alnum_32")
    pw_dice = generate_quantum_passphrase("diceware_8")

    assert len(pw_b64["passphrase"]) == 43
    assert pw_b64["security_audit"]["security_tier"] == "POST-QUANTUM SAFE"
    assert len(pw_mix["passphrase"]) == 32
    assert pw_mix["security_audit"]["grover_effective_bits"] >= 95.0
    assert len(pw_dice["passphrase"].split("-")) == 9

    # Strength evaluator distinguishes weak PINs/words from post-quantum passphrases
    weak_pin = evaluate_post_quantum_strength("pbkdf2_passphrase", passphrase="7391", iterations=600000)
    weak_word = evaluate_post_quantum_strength("pbkdf2_passphrase", passphrase="obsidian", iterations=600000)
    assert weak_pin["security_tier"] == "CRITICAL"
    assert weak_word["security_tier"] == "CRITICAL"
    assert len(weak_pin["warnings"]) >= 1
    assert len(weak_word["warnings"]) >= 1


def test_vault_qrng_text_and_binary_file_aad_and_tamper_detection():
    msg = "Top-Secret Quantum-Safe AES-256-GCM Dispatch: 2026-OBSIDIAN!"
    aad = "sender=alice;clearance=cnsa-2.0"

    enc = vault_encrypt(
        key_mode="qrng_raw",
        payload_type="text",
        plaintext=msg,
        aad=aad,
        output_format="obv1",
    )
    assert enc["aborted"] is False
    assert enc["format"] == "OBV1"
    assert enc["encrypted_token"].startswith("OBV1.")
    assert enc["aad_bound"] is True
    assert enc["tag_bits"] == 128
    assert enc["circuit"]["num_qubits"] == 8

    meta = vault_inspect_token(enc["encrypted_token"])
    assert meta["format"] == "OBV1"
    assert meta["key_mode"] == "qrng_raw"
    assert meta["aad_required"] is True
    assert meta["key_fingerprint"] == enc["key_fingerprint"]

    # Decrypt with Hex key AND Base64URL key
    dec_hex = vault_decrypt(enc["encrypted_token"], key_input=enc["key_hex"], aad=aad)
    dec_b64 = vault_decrypt(enc["encrypted_token"], key_input=enc["key_b64url"], aad=aad)
    assert dec_hex["verified"] is True
    assert dec_hex["aad_verified"] is True
    assert dec_hex["plaintext"] == msg
    assert dec_b64["plaintext"] == msg

    # Missing AAD, mismatched AAD, wrong key, and 1-bit tamper MUST fail 128-bit GHASH authentication
    with pytest.raises(ValueError, match="AAD"):
        vault_decrypt(enc["encrypted_token"], key_input=enc["key_hex"], aad=None)
    with pytest.raises(ValueError, match="Authentication Tag FAILED"):
        vault_decrypt(enc["encrypted_token"], key_input=enc["key_hex"], aad="sender=eve;clearance=cnsa-2.0")
    wrong_key = generate_qrng_256bit_key()["key_hex"]
    with pytest.raises(ValueError, match="Authentication Tag FAILED"):
        vault_decrypt(enc["encrypted_token"], key_input=wrong_key, aad=aad)

    tampered = vault_tamper_ciphertext(enc["encrypted_token"])
    with pytest.raises(ValueError, match="Authentication Tag FAILED"):
        vault_decrypt(tampered["tampered_token"], key_input=enc["key_hex"], aad=aad)

    # Real binary file encryption & exact byte-for-byte roundtrip
    raw_file = bytes(range(256)) * 12  # 3,072 arbitrary binary bytes
    file_enc = vault_encrypt(
        key_mode="qrng_raw",
        payload_type="file",
        file_b64=base64.b64encode(raw_file).decode("ascii"),
        filename="quantum_blueprint.bin",
        mime_type="application/octet-stream",
        key_input=enc["key_hex"],
    )
    assert file_enc["payload_type"] == "file"
    assert file_enc["filename"] == "quantum_blueprint.bin"

    file_dec = vault_decrypt(file_enc["encrypted_token"], key_input=enc["key_hex"])
    assert file_dec["verified"] is True
    assert file_dec["payload_type"] == "file"
    assert file_dec["filename"] == "quantum_blueprint.bin"
    assert base64.b64decode(file_dec["file_b64"]) == raw_file


def test_vault_bb84_qkd_hkdf_alice_bob_and_eve_abort():
    msg = "Authenticated via live Qiskit BB84 QKD + HKDF-SHA256 -> AES-256-GCM!"

    # 1. Clean BB84 channel: Alice encrypts -> Bob decrypts with Bob's sifted bits!
    enc = vault_encrypt(
        key_mode="bb84_qkd",
        payload_type="text",
        plaintext=msg,
        bb84_num_qubits=96,
        bb84_eve_present=False,
        seed=2026,
    )
    assert enc["aborted"] is False
    assert enc["bb84_telemetry"]["status"] == "SECURE"
    bob_bits = enc["bb84_telemetry"]["bob_key_bits"]
    assert len(bob_bits) >= 16

    dec_bob = vault_decrypt(enc["encrypted_token"], bb84_key_bits=bob_bits)
    assert dec_bob["verified"] is True
    assert dec_bob["plaintext"] == msg

    # 2. Flip 1 bit of Bob's BB84 key -> HKDF derives completely different key -> GHASH fails!
    corrupted_bob = ("1" if bob_bits[0] == "0" else "0") + bob_bits[1:]
    with pytest.raises(ValueError, match="Authentication Tag FAILED"):
        vault_decrypt(enc["encrypted_token"], bb84_key_bits=corrupted_bob)

    # 3. Eve intercept-resend attack -> QBER exceeds 11% -> Vault auto-aborts encryption!
    aborted = vault_encrypt(
        key_mode="bb84_qkd",
        payload_type="text",
        plaintext=msg,
        bb84_num_qubits=96,
        bb84_eve_present=True,
        bb84_eve_rate=1.0,
        bb84_qber_threshold=0.11,
        seed=1337,
    )
    assert aborted["aborted"] is True
    assert "encrypted_token" not in aborted
    assert aborted["bb84_telemetry"]["eavesdropper_detected"] is True
    assert aborted["bb84_telemetry"]["qber_percent"] > 11.0


def test_vault_pbkdf2_obv1_and_eoe1_interoperability_and_grover_resistance():
    strong_pw = generate_quantum_passphrase("base64_256")["passphrase"]
    msg = "Strong 256-bit quantum passphrase resists Grover's wordlist oracle completely!"

    # 1. OBV1. format with AAD (must NOT leak key fingerprint in passphrase envelope)
    obv = vault_encrypt(
        key_mode="pbkdf2_passphrase",
        payload_type="text",
        plaintext=msg,
        passphrase=strong_pw,
        iterations=100000,
        aad="vault-header=v2.7",
        output_format="obv1",
    )
    parsed = parse_obv1_token(obv["encrypted_token"])
    assert parsed["key_fingerprint"] == ""
    dec_obv = vault_decrypt(obv["encrypted_token"], passphrase=strong_pw, aad="vault-header=v2.7")
    assert dec_obv["plaintext"] == msg

    # 2. EOE1. format interoperable with Module 6 decryptor AND resistant to Grover wordlist attack
    eoe = vault_encrypt(
        key_mode="pbkdf2_passphrase",
        payload_type="text",
        plaintext=msg,
        passphrase=strong_pw,
        iterations=10000,
        output_format="eoe1",
    )
    assert eoe["format"] == "EOE1"
    assert eoe["encrypted_token"].startswith("EOE1.")

    assert vault_decrypt(eoe["encrypted_token"], passphrase=strong_pw)["plaintext"] == msg
    assert decrypt_eoe1_aes_gcm(eoe["encrypted_token"], strong_pw)["plaintext"] == msg

    # Prove Tab 06's Grover Wordlist Oracle finds M=0 solutions against a Vault-generated passphrase
    grover = run_aes_gcm_grover_attack(eoe["encrypted_token"], attack_mode="wordlist_256", shots=128)
    assert grover["success"] is False
    assert grover["found_in_space"] is False
    assert grover["decrypted_plaintext"] is None


def test_vault_api_endpoints_end_to_end():
    h = client.get("/api/health")
    assert h.status_code == 200
    assert "quantum_safe_vault" in h.json()["modules"]

    # QRNG key endpoint
    rk = client.post("/api/vault/qrng-key", json={})
    assert rk.status_code == 200
    key_hex = rk.json()["key_hex"]
    assert len(key_hex) == 64

    # Passphrase + audit endpoints
    rp = client.post("/api/vault/passphrase", json={"style": "alnum_32"})
    assert rp.status_code == 200
    assert len(rp.json()["passphrase"]) == 32

    ra = client.post("/api/vault/audit", json={"key_mode": "pbkdf2_passphrase", "passphrase": "7391", "iterations": 600000})
    assert ra.status_code == 200
    assert ra.json()["security_tier"] == "CRITICAL"

    # BB84 vault key endpoint
    rb = client.post("/api/vault/bb84-key", json={"num_qubits": 64, "eve_present": False, "seed": 99})
    assert rb.status_code == 200
    assert rb.json()["aborted"] is False

    # Encrypt -> Inspect -> Decrypt -> Tamper -> Reject (400)
    re_enc = client.post(
        "/api/vault/encrypt",
        json={
            "key_mode": "qrng_raw",
            "payload_type": "text",
            "plaintext": "Vault HTTP API roundtrip!",
            "key_input": key_hex,
            "aad": "api-test=1",
        },
    )
    assert re_enc.status_code == 200
    tok = re_enc.json()["encrypted_token"]

    ri = client.post("/api/vault/inspect", json={"ciphertext_token": tok})
    assert ri.status_code == 200
    assert ri.json()["aad_required"] is True

    rd = client.post(
        "/api/vault/decrypt",
        json={"ciphertext_token": tok, "key_input": key_hex, "aad": "api-test=1"},
    )
    assert rd.status_code == 200
    assert rd.json()["plaintext"] == "Vault HTTP API roundtrip!"

    rt = client.post("/api/vault/tamper", json={"ciphertext_token": tok})
    assert rt.status_code == 200
    rd_bad = client.post(
        "/api/vault/decrypt",
        json={"ciphertext_token": rt.json()["tampered_token"], "key_input": key_hex, "aad": "api-test=1"},
    )
    assert rd_bad.status_code == 400
