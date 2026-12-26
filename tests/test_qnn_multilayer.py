"""Tests for Module 5: 6-Qubit Qiskit QNN Classifier & Recursive Multi-Layer Onion Peeler."""

import base64
import json

from fastapi.testclient import TestClient
import numpy as np

from backend.main import app
from backend.quantum.classical_grover import repeating_xor_encrypt_hex, vigenere_transform
from backend.quantum.multilayer_peeler import encrypt_multilayer, run_qnn_multilayer_crack
from backend.quantum.qnn_classifier import (
    _fast_batch_quantum_expectations,
    _qiskit_quantum_expectations,
    classify_with_qnn,
    extract_crypto_features,
    get_qnn_model,
    get_qnn_status,
    train_qnn_model,
    unpack_qnn_params,
)
from backend.quantum.symmetric_grover import caesar_shift_text, encrypt_message, xor_encrypt_hex

client = TestClient(app)


def test_qnn_qiskit_statevector_exact_equivalence():
    """Verify fast vectorized QNN simulator matches Qiskit Statevector to < 1e-12."""
    model = get_qnn_model()
    angles, _, _ = unpack_qnn_params(np.array(model["flat_params"], dtype=np.float64))
    feat, _ = extract_crypto_features("Quantum computers run variational circuits in Hilbert space.")
    qk_obs, qc = _qiskit_quantum_expectations(feat, angles)
    np_obs = _fast_batch_quantum_expectations(feat[None, :], angles)[0]
    assert np.max(np.abs(qk_obs - np_obs)) < 1e-12
    assert qc.num_qubits == 6


def test_qnn_bundled_model_accuracy_and_7class_inference():
    """Verify pre-trained 6-qubit QNN achieves high accuracy and classifies all 7 families."""
    status = get_qnn_status()
    assert status["val_accuracy"] >= 0.85
    assert status["num_qubits"] == 6
    assert len(status["confusion_matrix"]) == 7
    assert "OPENQASM 2.0;" in status["circuit"]["qasm"]

    sample_pt = "Quantum neural networks identify nested encryption layers accurately across every cipher family!"
    assert classify_with_qnn(sample_pt, include_circuit=False)["predicted_class"] == "plaintext"
    assert classify_with_qnn(caesar_shift_text(sample_pt, 9), include_circuit=False)["predicted_class"] == "caesar"
    assert (
        classify_with_qnn(vigenere_transform(sample_pt, "QUANTUM", decrypt=False), include_circuit=False)[
            "predicted_class"
        ]
        == "vigenere"
    )
    assert (
        classify_with_qnn(xor_encrypt_hex(sample_pt, 0x5A)["ciphertext_hex"], include_circuit=False)["predicted_class"]
        == "xor_single"
    )
    assert (
        classify_with_qnn(repeating_xor_encrypt_hex(sample_pt, "OBSIDIAN")["ciphertext_hex"], include_circuit=False)[
            "predicted_class"
        ]
        == "xor_repeating"
    )
    b64_wrapped = base64.b64encode(sample_pt.encode("utf-8")).decode("ascii")
    assert classify_with_qnn(b64_wrapped, include_circuit=False)["predicted_class"] == "encoding"
    qspn_tok = encrypt_message(sample_pt[:45], key_bits=6, key_int=31, mode="ctr")["encrypted_token"]
    assert classify_with_qnn(qspn_tok, include_circuit=False)["predicted_class"] == "qspn_block"


def test_recursive_qnn_grover_onion_peeler_3layer_and_4layer():
    """Verify recursive QNN + Grover peeler cracks 3- and 4-layer nested ciphertexts back to exact plaintext."""
    msg = "Quantum neural networks identify nested encryption layers and guide Grover circuits to peel every layer!"

    # 4-layer stack: Caesar(+7) -> Q-SPN 6-bit(27) -> Single-Byte XOR(0x6B) -> Base64
    enc4 = encrypt_multilayer(
        msg,
        [
            {"type": "caesar", "key": 7},
            {"type": "qspn", "key_bits": 6, "key": 27},
            {"type": "xor_single", "key": "0x6B"},
            {"type": "base64"},
        ],
    )
    res4 = run_qnn_multilayer_crack(enc4["final_ciphertext"], max_layers=5, shots=256)
    assert res4["success"] is True
    assert res4["layers_peeled"] == 4
    assert res4["final_plaintext"] == msg
    assert len(res4["key_chain"]) == 4

    # 3-layer stack: Vigenère("QUANTUM") -> Single-Byte XOR(0x5A) -> Base64
    enc3 = encrypt_multilayer(
        msg,
        [
            {"type": "vigenere", "key": "QUANTUM"},
            {"type": "xor_single", "key": "0x5A"},
            {"type": "base64"},
        ],
    )
    res3 = run_qnn_multilayer_crack(enc3["final_ciphertext"], max_layers=5, shots=256)
    assert res3["success"] is True
    assert res3["layers_peeled"] == 3
    assert res3["final_plaintext"] == msg

    # 3-layer polyalphabetic stack: Vigenère("OBSIDIAN") -> Repeating-Key XOR("ICE") -> Base64
    enc_rep = encrypt_multilayer(
        msg,
        [
            {"type": "vigenere", "key": "OBSIDIAN"},
            {"type": "xor_repeating", "key": "ICE"},
            {"type": "base64"},
        ],
    )
    res_rep = run_qnn_multilayer_crack(enc_rep["final_ciphertext"], max_layers=5, shots=256)
    assert res_rep["success"] is True
    assert res_rep["layers_peeled"] == 3
    assert res_rep["final_plaintext"] == msg


def test_qnn_live_training_without_overwriting_disk():
    """Verify Parameter-Shift Rule live QNN trainer converges cleanly."""
    res = train_qnn_model(samples_per_class=14, max_iter=15, seed=99, save_to_disk=False)
    assert res["epochs_completed"] >= 5
    assert res["train_accuracy"] >= 0.75
    assert res["qiskit_statevector_max_diff"] < 1e-12
    # Reload bundled high-accuracy checkpoint back into memory cache
    import backend.quantum.qnn_classifier as qc_mod

    qc_mod._CACHED_MODEL = None
    assert get_qnn_model()["val_accuracy"] >= 0.85


def test_qnn_api_endpoints_and_post_quantum_guard():
    st = client.get("/api/qnn/status")
    assert st.status_code == 200
    assert st.json()["num_qubits"] == 6

    msg = "API test for nested multi-layer encryption peeled by our 6-qubit QNN and Grover circuits!"
    enc = client.post(
        "/api/qnn/multilayer/encrypt",
        json={
            "plaintext": msg,
            "layers": [
                {"type": "qspn", "key_bits": 6, "key": 19},
                {"type": "xor_single", "key": "0x42"},
                {"type": "base64"},
            ],
        },
    )
    assert enc.status_code == 200
    ct = enc.json()["final_ciphertext"]

    cls_r = client.post("/api/qnn/classify", json={"text_input": ct})
    assert cls_r.status_code == 200
    assert cls_r.json()["predicted_class"] == "encoding"

    crk = client.post("/api/qnn/multilayer/crack", json={"ciphertext_input": ct, "max_layers": 5, "shots": 256})
    assert crk.status_code == 200
    cd = crk.json()
    assert cd["success"] is True
    assert cd["layers_peeled"] == 3
    assert cd["final_plaintext"] == msg

    # Post-quantum EOE1 envelope is flagged cleanly
    eoe_payload = base64.urlsafe_b64encode(
        json.dumps({"v": 1, "alg": "A256GCM", "kdf": "PBKDF2", "hash": "SHA-256", "iter": 600000}).encode()
    ).decode().rstrip("=")
    pq = client.post("/api/qnn/multilayer/crack", json={"ciphertext_input": f"EOE1.{eoe_payload}"})
    assert pq.status_code == 200
    assert pq.json()["infeasible"] is True
