"""Tests for Module 4: Small-Key RSA & Shor's Algorithm Quantum Factoring."""

import pytest

from backend.quantum.rsa_shor import (
    generate_rsa_keys,
    rsa_decrypt_text,
    rsa_encrypt_text,
    run_shor_attack,
)


@pytest.mark.parametrize("p,q", [(3, 5), (3, 7), (5, 7), (7, 11), (11, 13)])
def test_rsa_and_shor_quantum_factoring(p, q):
    keys = generate_rsa_keys(p, q)
    assert keys["n"] == p * q
    assert (keys["e"] * keys["d"]) % keys["phi"] == 1

    msg = f"RSA-{p*q} secret!"
    enc = rsa_encrypt_text(msg, keys["e"], keys["n"])
    dec = rsa_decrypt_text(
        ciphertext_blocks=enc["ciphertext_blocks"],
        d=keys["d"],
        n=keys["n"],
        chunk_bits=enc["chunk_bits"],
        original_byte_length=enc["original_byte_length"],
    )
    assert dec["plaintext"] == msg

    # Launch Shor's Quantum Phase Estimation factoring attack
    atk = run_shor_attack(
        n=keys["n"],
        e=keys["e"],
        shots=512,
        ciphertext_blocks=enc["ciphertext_blocks"],
        chunk_bits=enc["chunk_bits"],
        original_byte_length=enc["original_byte_length"],
    )
    assert atk["success"] is True
    assert {atk["recovered_p"], atk["recovered_q"]} == {p, q}
    assert atk["recovered_d"] == keys["d"]
    assert atk["decrypted_plaintext"] == msg
    assert "OPENQASM 2.0;" in atk["circuit"]["qasm"]
