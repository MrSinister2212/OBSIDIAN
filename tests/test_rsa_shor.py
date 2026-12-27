"""Tests for Module 4 (Upgrade #3): Up to 16-Bit RSA & Iterative QPE (IQPE) Shor Factoring."""

from fastapi.testclient import TestClient
import pytest
from qiskit_aer import AerSimulator

from backend.main import app
from backend.quantum.rsa_shor import (
    _simulate_iqpe_statevector_exact,
    build_shor_iqpe_dynamic_circuit,
    generate_rsa_keys,
    rsa_decrypt_text,
    rsa_encrypt_text,
    run_shor_attack,
)

client = TestClient(app)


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

    # Launch Shor's Iterative QPE (IQPE) factoring attack (default n+1 qubits)
    atk = run_shor_attack(
        n=keys["n"],
        e=keys["e"],
        shots=256,
        algorithm="iqpe",
        ciphertext_blocks=enc["ciphertext_blocks"],
        chunk_bits=enc["chunk_bits"],
        original_byte_length=enc["original_byte_length"],
    )
    assert atk["success"] is True
    assert atk["algorithm"] == "iqpe"
    assert atk["counting_qubits"] == 1
    assert atk["total_qubits"] == keys["modulus_bits"] + 1
    assert {atk["recovered_p"], atk["recovered_q"]} == {p, q}
    assert atk["recovered_d"] == keys["d"]
    assert atk["decrypted_plaintext"] == msg
    assert "OPENQASM 2.0;" in atk["circuit"]["qasm"]


def test_iqpe_exact_statevector_matches_qiskit_aer_dynamic_circuit():
    """Verify vectorized (n+1)-qubit IQPE simulator matches Qiskit Aer dynamic reset+if_test IQPE."""
    sim = AerSimulator(method="statevector")
    # For N=15, a=7, true order is r=4 -> exact phase support is {0/4, 1/4, 2/4, 3/4} with 25% each!
    n, a, n_bits, shots = 15, 7, 8, 512
    dyn_qc = build_shor_iqpe_dynamic_circuit(a, n, n_bits=n_bits)
    assert dyn_qc.num_qubits == 5  # 1 recycled counting qubit + 4 work qubits (vs 12q standard QPE!)

    aer_counts = sim.run(dyn_qc, shots=shots, seed_simulator=2026).result().get_counts()
    vec_counts, trace = _simulate_iqpe_statevector_exact(a, n, n_bits=n_bits, shots=shots, seed=2026)

    expected_states = {"00000000", "01000000", "10000000", "11000000"}
    assert set(aer_counts.keys()) == expected_states
    assert set(vec_counts.keys()) == expected_states
    assert len(trace) == n_bits
    # Total variation distance between Qiskit Aer dynamic circuit and exact vectorized IQPE must be tiny (< 0.08)
    tvd = 0.5 * sum(abs(aer_counts.get(s, 0) - vec_counts.get(s, 0)) / shots for s in expected_states)
    assert tvd < 0.08

    # Also verify non-power-of-2 order (N=21, a=2, r=6 -> non-dyadic phases s/6 with live phase feedback!)
    n2, a2, n_bits2, shots2 = 21, 2, 10, 1024
    dyn_qc2 = build_shor_iqpe_dynamic_circuit(a2, n2, n_bits=n_bits2)
    assert dyn_qc2.num_qubits == 6  # 1 recycled counting qubit + 5 work qubits
    aer_counts2 = sim.run(dyn_qc2, shots=shots2, seed_simulator=2027).result().get_counts()
    vec_counts2, trace2 = _simulate_iqpe_statevector_exact(a2, n2, n_bits=n_bits2, shots=shots2, seed=2027)
    assert len(trace2) == n_bits2
    all_keys2 = set(aer_counts2.keys()) | set(vec_counts2.keys())
    tvd2 = 0.5 * sum(abs(aer_counts2.get(s, 0) - vec_counts2.get(s, 0)) / shots2 for s in all_keys2)
    assert tvd2 < 0.12


@pytest.mark.parametrize(
    "p,q",
    [
        (29, 37),    # 1,073 (11-bit -> 12q IQPE vs 33q Std QPE)
        (59, 61),    # 3,599 (12-bit -> 13q IQPE vs 36q Std QPE)
        (101, 103),  # 10,403 (14-bit -> 15q IQPE vs 42q Std QPE)
        (179, 181),  # 32,399 (15-bit -> 16q IQPE vs 45q Std QPE)
        (251, 257),  # 64,507 (16-bit -> 17q IQPE vs 48q Std QPE!)
        (241, 271),  # 65,311 (16-bit -> 17q IQPE vs 48q Std QPE!)
    ],
)
def test_16bit_iqpe_shor_factoring_and_token_decryption(p, q):
    """Verify Beauregard/Kitaev IQPE factors 11-bit through 16-bit RSA moduli (N <= 65,535) in n+1 qubits."""
    keys = generate_rsa_keys(p, q)
    n = keys["n"]
    nw = n.bit_length()
    assert keys["iqpe_qubits"] == nw + 1
    assert keys["standard_qpe_qubits"] == 3 * nw

    msg = f"16-bit IQPE broke RSA modulus {n}!"
    enc = rsa_encrypt_text(msg, keys["e"], n)
    atk = run_shor_attack(encrypted_token=enc["encrypted_token"], algorithm="iqpe", shots=256)

    assert atk["success"] is True
    assert {atk["recovered_p"], atk["recovered_q"]} == {p, q}
    assert atk["recovered_d"] == keys["d"]
    assert atk["decrypted_plaintext"] == msg
    assert atk["counting_qubits"] == 1
    assert atk["total_qubits"] == nw + 1
    assert atk["qubits_saved"] == 2 * nw - 1
    assert len(atk["iqpe_trace"]) == 2 * nw
    assert "OPENQASM 2.0;" in atk["circuit"]["qasm"]


def test_legacy_parallel_qpe_comparison_and_16bit_api():
    """Verify legacy QPE still works for N <= 247, rejects N > 247 cleanly, and IQPE API breaks 16-bit RSA."""
    # Legacy QPE on N=15
    qpe_res = run_shor_attack(n=15, e=3, algorithm="qpe", shots=256)
    assert qpe_res["success"] is True
    assert qpe_res["algorithm"] == "qpe"
    assert qpe_res["counting_qubits"] == 8

    # API 16-bit keygen -> encrypt -> IQPE Shor crack
    kg = client.post("/api/rsa/keygen", json={"p": 251, "q": 257})
    assert kg.status_code == 200
    kd = kg.json()
    assert kd["n"] == 64507
    assert kd["iqpe_qubits"] == 17

    msg = "API 16-bit IQPE test!"
    enc = client.post("/api/rsa/encrypt", json={"plaintext": msg, "e": kd["e"], "n": kd["n"]})
    assert enc.status_code == 200
    tok = enc.json()["encrypted_token"]

    # Legacy QPE rejected cleanly for 16-bit N=64,507
    bad_qpe = client.post("/api/rsa/shor-attack", json={"encrypted_token": tok, "algorithm": "qpe"})
    assert bad_qpe.status_code == 400

    # IQPE succeeds cleanly on 16-bit N=64,507 in 17 qubits!
    atk = client.post("/api/rsa/shor-attack", json={"encrypted_token": tok, "algorithm": "iqpe", "shots": 256})
    assert atk.status_code == 200
    ad = atk.json()
    assert ad["success"] is True
    assert {ad["recovered_p"], ad["recovered_q"]} == {251, 257}
    assert ad["total_qubits"] == 17
    assert ad["qubits_saved"] == 31
    assert ad["decrypted_plaintext"] == msg
