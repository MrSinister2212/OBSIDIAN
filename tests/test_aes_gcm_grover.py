"""Tests for Upgrade #2: Real AES-256-GCM (EOE1.) Grover Wordlist & PIN Quantum Cracker."""

from fastapi.testclient import TestClient
import pytest

from backend.main import app
from backend.quantum.aes_gcm_grover import (
    WORDLIST_256,
    WORDLIST_1024,
    decrypt_eoe1_aes_gcm,
    encrypt_eoe1_aes_gcm,
    inspect_eoe1_token,
    run_aes_gcm_grover_attack,
)

client = TestClient(app)


def test_eoe1_real_aes256_gcm_roundtrip_and_tag_verification():
    """Verify real OpenSSL AES-256-GCM + PBKDF2-SHA256 EOE1. token encryption, inspection, and tag integrity."""
    msg = "There is a darkness up ahead, I'll see you where the shadow ends."
    enc = encrypt_eoe1_aes_gcm(msg, passphrase="obsidian", iterations=10000, key_bits=256)
    tok = enc["encrypted_token"]
    assert tok.startswith("EOE1.")
    assert enc["alg"] == "A256GCM"
    assert len(enc["derived_key_hex"]) == 64  # 32 bytes = 256 bits

    meta = inspect_eoe1_token(tok)
    assert meta["alg"] == "A256GCM"
    assert meta["kdf"] == "PBKDF2"
    assert meta["hash_label"] == "SHA-256"
    assert meta["iterations"] == 10000
    assert meta["tag_bits"] == 128

    dec = decrypt_eoe1_aes_gcm(tok, passphrase="obsidian")
    assert dec["verified"] is True
    assert dec["plaintext"] == msg
    assert dec["derived_key_hex"] == enc["derived_key_hex"]

    # Wrong passphrase MUST fail 128-bit GCM authentication tag check
    with pytest.raises(ValueError, match="authentication tag"):
        decrypt_eoe1_aes_gcm(tok, passphrase="wrong-password")


def test_grover_cracks_eoe1_built_in_wordlist_and_3digit_and_4digit_pin():
    """Verify Qiskit Grover circuits crack EOE1. AES-256-GCM across 256-word, 3-digit PIN, and 4-digit PIN spaces."""
    assert len(WORDLIST_256) == 256
    assert len(WORDLIST_1024) == 1024

    msg = "Authenticated 128-bit GHASH tag oracle marks the unique weak passphrase in Hilbert space!"

    # 1. Built-in 256-word dictionary (9 qubits, 12 Grover iters)
    enc_w = encrypt_eoe1_aes_gcm(msg, passphrase="quantum", iterations=5000, key_bits=256)
    res_w = run_aes_gcm_grover_attack(enc_w["encrypted_token"], attack_mode="wordlist_256", shots=256)
    assert res_w["success"] is True
    assert res_w["gcm_tag_verified"] is True
    assert res_w["recovered_passphrase"] == "quantum"
    assert res_w["decrypted_plaintext"] == msg
    assert res_w["num_qubits"] == 9
    assert res_w["top_measured_probability"] >= 0.90
    assert "OPENQASM 2.0;" in res_w["circuit"]["qasm"]

    # 2. 3-digit PIN 000-999 (11 qubits, 25 Grover iters)
    enc_p3 = encrypt_eoe1_aes_gcm(msg, passphrase="407", iterations=2000, key_bits=256)
    res_p3 = run_aes_gcm_grover_attack(enc_p3["encrypted_token"], attack_mode="pin3", shots=256)
    assert res_p3["success"] is True
    assert res_p3["recovered_passphrase"] == "407"
    assert res_p3["recovered_index"] == 407
    assert res_p3["num_qubits"] == 11
    assert res_p3["decrypted_plaintext"] == msg

    # 3. Full 4-digit PIN 0000-9999 (15 qubits, 100 Grover iters, N=16,384!)
    enc_p4 = encrypt_eoe1_aes_gcm(msg, passphrase="7391", iterations=2000, key_bits=256)
    res_p4 = run_aes_gcm_grover_attack(enc_p4["encrypted_token"], attack_mode="pin4", shots=256)
    assert res_p4["success"] is True
    assert res_p4["recovered_passphrase"] == "7391"
    assert res_p4["recovered_index"] == 7391
    assert res_p4["num_qubits"] == 15
    assert res_p4["hilbert_space_size"] == 16384
    assert res_p4["speedup_vs_classical_avg"] >= 40.0
    assert res_p4["decrypted_plaintext"] == msg


def test_grover_custom_wordlist_600k_iters_and_strong_passphrase_resistance():
    """Verify 600K-iteration external-style EOE1. cracks with custom wordlist, while strong passphrases resist."""
    msg = "High-iteration WebCrypto EOE1 envelope tested with Grover custom wordlist!"

    # 600,000-iteration PBKDF2-SHA256 EOE1 token
    enc_600k = encrypt_eoe1_aes_gcm(msg, passphrase="shadow", iterations=600000, key_bits=256)
    res_600k = run_aes_gcm_grover_attack(
        enc_600k["encrypted_token"],
        attack_mode="custom_wordlist",
        custom_wordlist="alpha\nbravo\nshadow\ndelta\necho\nvortex\nobsidian\nquantum",
        shots=256,
    )
    assert res_600k["success"] is True
    assert res_600k["recovered_passphrase"] == "shadow"
    assert res_600k["decrypted_plaintext"] == msg
    assert res_600k["envelope"]["iterations"] == 600000

    # Strong high-entropy passphrase not in wordlist -> M=0 uniform superposition, uncracked!
    enc_strong = encrypt_eoe1_aes_gcm(msg, passphrase="xK9#mP2!vQ8$zL4@rT7-Safe", iterations=2000, key_bits=256)
    res_strong = run_aes_gcm_grover_attack(enc_strong["encrypted_token"], attack_mode="wordlist_256", shots=256)
    assert res_strong["success"] is False
    assert res_strong["found_in_space"] is False
    assert res_strong["decrypted_plaintext"] is None
    assert res_strong["top_measured_probability"] < 0.20


def test_aes_gcm_grover_api_endpoints():
    """Verify all /api/aes-gcm/* FastAPI endpoints end-to-end."""
    h = client.get("/api/health")
    assert h.status_code == 200
    assert "aes_gcm_grover" in h.json()["modules"]

    msg = "API integration test for Upgrade #2 AES-256-GCM Grover Wordlist Cracker."
    enc = client.post(
        "/api/aes-gcm/encrypt",
        json={"plaintext": msg, "passphrase": "obsidian2026", "iterations": 2000, "key_bits": 256},
    )
    assert enc.status_code == 200
    tok = enc.json()["encrypted_token"]

    insp = client.post("/api/aes-gcm/inspect", json={"ciphertext_token": tok})
    assert insp.status_code == 200
    assert insp.json()["alg"] == "A256GCM"

    dec = client.post("/api/aes-gcm/decrypt", json={"ciphertext_token": tok, "passphrase": "obsidian2026"})
    assert dec.status_code == 200
    assert dec.json()["plaintext"] == msg

    bad_dec = client.post("/api/aes-gcm/decrypt", json={"ciphertext_token": tok, "passphrase": "wrong"})
    assert bad_dec.status_code == 400

    # Crack across 1,024-entry extended dictionary (11 qubits!)
    crk = client.post(
        "/api/aes-gcm/grover-crack",
        json={"ciphertext_token": tok, "attack_mode": "wordlist_1024", "shots": 256},
    )
    assert crk.status_code == 200
    cd = crk.json()
    assert cd["success"] is True
    assert cd["recovered_passphrase"] == "obsidian2026"
    assert cd["decrypted_plaintext"] == msg
    assert cd["num_qubits"] == 11
