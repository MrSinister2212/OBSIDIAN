"""Tests for Module 2: BB84 QKD & Quantum-Key OTP Encryption."""

from backend.quantum.bb84_qkd import bb84_decrypt_text, bb84_encrypt_text, run_bb84_simulation


def test_bb84_clean_channel_zero_qber():
    res = run_bb84_simulation(num_qubits=64, eve_present=False, seed=123)
    assert res["status"] == "SECURE"
    assert res["eavesdropper_detected"] is False
    assert res["qber"] == 0.0
    assert res["final_key_mismatches"] == 0
    assert res["alice_key_bits"] == res["bob_key_bits"]
    assert res["key_length_bits"] >= 8
    assert "OPENQASM 2.0;" in res["circuit"]["qasm"]

    # Roundtrip OTP encryption/decryption
    msg = "Quantum Key Distribution works!"
    enc = bb84_encrypt_text(msg, res["alice_key_bits"])
    dec = bb84_decrypt_text(enc["ciphertext_hex"], res["bob_key_bits"])
    assert dec["plaintext"] == msg


def test_bb84_with_eve_detects_eavesdropper():
    res = run_bb84_simulation(
        num_qubits=120,
        eve_present=True,
        eve_intercept_rate=1.0,
        qber_threshold=0.11,
        seed=42,
    )
    assert res["eve_intercepted_count"] == 120
    assert res["eavesdropper_detected"] is True
    assert res["status"] == "COMPROMISED"
    assert res["qber_percent"] > 11.0
    assert res["true_sifted_qber_percent"] > 15.0
