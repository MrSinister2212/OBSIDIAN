"""Tests for Module 3: Quantum One-Time Pad (QOTP) State & Text Encryption."""

import pytest

from backend.quantum.qotp import (
    run_qotp_state_protocol,
    run_qotp_text_decrypt,
    run_qotp_text_encrypt,
)


@pytest.mark.parametrize("preset", ["zero", "one", "plus", "minus", "plus_i", "minus_i"])
def test_qotp_state_perfect_recovery_and_maximal_mixing(preset):
    res = run_qotp_state_protocol(
        preset=preset,
        key_x=1,
        key_z=1,
        decrypt_key_x=1,
        decrypt_key_z=1,
        shots=256,
    )
    assert res["keys_match"] is True
    assert res["decrypted"]["fidelity_to_original"] == pytest.approx(1.0, abs=1e-5)
    # Information-theoretic secrecy proof: ensemble rho_avg == I/2
    sp = res["security_proof"]
    assert sp["is_perfectly_mixed"] is True
    assert sp["von_neumann_entropy_bits"] == pytest.approx(1.0, abs=1e-5)
    assert sp["trace_distance_from_maximally_mixed"] < 1e-6


def test_qotp_wrong_key_corrupts_quantum_state():
    # For |+>, wrong Z key flips |+> to |-> (orthogonal -> fidelity 0.0!)
    res = run_qotp_state_protocol(
        preset="plus",
        key_x=0,
        key_z=1,
        decrypt_key_x=0,
        decrypt_key_z=0,
        shots=256,
    )
    assert res["keys_match"] is False
    assert res["decrypted"]["fidelity_to_original"] == pytest.approx(0.0, abs=1e-5)


def test_qotp_text_roundtrip_and_wrong_key():
    msg = "Pauli X/Z QOTP!"
    enc = run_qotp_text_encrypt(msg, wrong_key_test=True, shots=128)
    assert enc["roundtrip_exact"] is True
    assert enc["verified_decrypted_plaintext"] == msg
    assert enc["wrong_key_plaintext"] != msg

    dec = run_qotp_text_decrypt(
        ciphertext_hex=enc["ciphertext_hex"],
        key_hex=enc["key_hex"],
        num_bits=enc["num_qubits_total"],
    )
    assert dec["plaintext"] == msg
