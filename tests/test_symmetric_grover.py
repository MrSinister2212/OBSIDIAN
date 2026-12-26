"""Tests for Module 1: Reversible Q-SPN Cipher & Grover's Quantum Brute-Force."""

from qiskit_aer import AerSimulator

from backend.quantum.symmetric_grover import (
    build_single_block_cipher_circuit,
    caesar_shift_text,
    decrypt_block,
    decrypt_message,
    decrypt_pasted_ciphertext,
    encrypt_block,
    encrypt_message,
    run_ciphertext_only_grover_attack,
    run_grover_attack,
    xor_encrypt_hex,
)


def test_qspn_block_bijectivity_and_circuit_equivalence():
    """Verify Q-SPN is strictly bijective in P and K and matches the Qiskit circuit bit-for-bit."""
    sim = AerSimulator()
    n_bits = 3
    for k in range(1 << n_bits):
        outputs = [encrypt_block(p, k, n_bits) for p in range(1 << n_bits)]
        assert len(set(outputs)) == (1 << n_bits), "Not bijective in plaintext P"
        for p, c in enumerate(outputs):
            assert decrypt_block(c, k, n_bits) == p

    # Bijectivity in key K for fixed plaintext P (ensures unique Grover solution)
    for p in range(1 << n_bits):
        outputs_k = [encrypt_block(p, k, n_bits) for k in range(1 << n_bits)]
        assert len(set(outputs_k)) == (1 << n_bits), "Not bijective in key K"

    # Bit-exact equivalence between classical implementation and Qiskit quantum circuit
    for p, k in [(0, 0), (5, 3), (7, 6), (2, 7)]:
        qc = build_single_block_cipher_circuit(n_bits, p, k)
        counts = sim.run(qc, shots=1).result().get_counts()
        measured = int(next(iter(counts.keys())), 2)
        assert measured == encrypt_block(p, k, n_bits)


def test_symmetric_message_roundtrip_ctr_and_ecb():
    msg = "Quantum Crypto: 42 & αβγ!"
    for mode in ("ctr", "ecb"):
        enc = encrypt_message(msg, key_bits=5, key_int=19, mode=mode)
        dec = decrypt_message(
            ciphertext_hex=enc["ciphertext_hex"],
            key_bits=enc["key_bits"],
            key_int=enc["key_int"],
            nonce=enc["nonce"],
            mode=mode,
            original_byte_length=enc["original_byte_length"],
        )
        assert dec["plaintext"] == msg

        # Wrong key must not recover original message
        wrong_dec = decrypt_message(
            ciphertext_hex=enc["ciphertext_hex"],
            key_bits=enc["key_bits"],
            key_int=(enc["key_int"] + 1) % 32,
            nonce=enc["nonce"],
            mode=mode,
            original_byte_length=enc["original_byte_length"],
        )
        assert wrong_dec["plaintext"] != msg


def test_grover_bruteforce_4bit_and_6bit_and_8bit():
    for key_bits, secret_key in [(4, 11), (6, 45), (8, 173)]:
        msg = f"Grover {key_bits}-bit test!"
        enc = encrypt_message(msg, key_bits=key_bits, key_int=secret_key, mode="ctr")
        atk = run_grover_attack(
            key_bits=key_bits,
            known_plaintext_block=enc["known_plaintext_block"],
            known_ciphertext_block=enc["known_ciphertext_block"],
            ciphertext_hex=enc["ciphertext_hex"],
            nonce=enc["nonce"],
            mode=enc["mode"],
            original_byte_length=enc["original_byte_length"],
            shots=512,
        )
        assert atk["success"] is True
        assert atk["recovered_key_int"] == secret_key
        assert atk["decrypted_plaintext"] == msg
        assert atk["top_measured_probability"] > 0.80
        # Simulated amplitude amplification matches theory closely
        for pt in atk["amplitude_evolution"]:
            assert abs(pt["simulated_probability"] - pt["theoretical_probability"]) < 1e-3
        assert "OPENQASM 2.0;" in atk["circuit"]["qasm"]


def test_ciphertext_only_grover_qspn_token_and_unknown_nonce():
    """Blindly brute-force pasted QSPN1 token and raw CTR hex (zero plaintext provided)."""
    msg = "Quantum circuits crack pasted ciphertext!"
    enc = encrypt_message(msg, key_bits=6, key_int=42, mode="ctr")
    # Pass ONLY the public encrypted token — no plaintext, no key!
    atk = run_ciphertext_only_grover_attack(enc["encrypted_token"], cipher_type="auto", shots=512)
    assert atk["success"] is True
    assert atk["detected_cipher"] == "qspn"
    assert atk["recovered_key_int"] == 42
    assert atk["decrypted_plaintext"] == msg
    assert atk["top_measured_probability"] > 0.85

    # Also test raw Q-SPN CTR hex with UNKNOWN nonce (joint 8-qubit key+nonce Grover search!)
    msg2 = "Secret message without nonce!"
    enc2 = encrypt_message(msg2, key_bits=4, key_int=9, mode="ctr")
    atk2 = run_ciphertext_only_grover_attack(
        enc2["ciphertext_hex"], cipher_type="qspn", key_bits=4, mode="ctr", nonce=None, shots=512
    )
    assert atk2["success"] is True
    assert atk2["joint_nonce_search"] is True
    assert atk2["recovered_key_int"] == 9
    assert atk2["recovered_nonce"] == enc2["nonce"]
    assert atk2["decrypted_plaintext"] == msg2


def test_ciphertext_only_grover_xor_and_caesar_and_crib():
    """Blindly crack pasted 8-bit XOR hex and Caesar text with auto-detection & crib support."""
    xor_msg = "Hidden secret unlocked by Grover!"
    xor_ct = xor_encrypt_hex(xor_msg, 0x5A)["ciphertext_hex"]
    res_xor = run_ciphertext_only_grover_attack(xor_ct, cipher_type="auto", shots=512)
    assert res_xor["success"] is True
    assert res_xor["detected_cipher"] == "xor_hex"
    assert res_xor["recovered_key_int"] == 0x5A
    assert res_xor["decrypted_plaintext"] == xor_msg

    caesar_msg = "Attack at dawn with quantum circuits!"
    caesar_ct = caesar_shift_text(caesar_msg, 7)
    res_caesar = run_ciphertext_only_grover_attack(caesar_ct, cipher_type="auto", shots=512)
    assert res_caesar["success"] is True
    assert res_caesar["detected_cipher"] == "caesar"
    assert res_caesar["recovered_key_int"] == 7
    assert res_caesar["decrypted_plaintext"] == caesar_msg

    # Standalone pasted decryptor works with the recovered key
    dec = decrypt_pasted_ciphertext(xor_ct, key_int=0x5A, cipher_type="xor_hex")
    assert dec["plaintext"] == xor_msg

    # Crib hint narrows down short non-English payloads cleanly
    short_ct = xor_encrypt_hex("ID:9981", 0x33)["ciphertext_hex"]
    res_crib = run_ciphertext_only_grover_attack(
        short_ct, cipher_type="xor_hex", known_crib="ID:", shots=512
    )
    assert res_crib["crib_matched"] is True
    assert res_crib["recovered_key_int"] == 0x33
    assert res_crib["decrypted_plaintext"] == "ID:9981"


def test_modern_aes_gcm_detection_and_base64_xor():
    import base64, json

    # 1. EOE1 AES-256-GCM envelope is accurately detected as post-quantum infeasible (not Caesar!)
    payload = base64.urlsafe_b64encode(
        json.dumps({"v": 1, "alg": "A256GCM", "kdf": "PBKDF2", "hash": "SHA-256", "iter": 600000}).encode()
    ).decode().rstrip("=")
    res = run_ciphertext_only_grover_attack(f"EOE1.{payload}", cipher_type="auto")
    assert res["success"] is False
    assert res["infeasible"] is True
    assert res["confidence"] == "INFEASIBLE"
    assert "A256GCM" in res["detected_cipher_label"]
    assert "600,000" in res["detected_cipher_label"]

    # 2. Base64-encoded 8-bit XOR ciphertext is auto-detected and cracked cleanly by Grover
    msg = "Base64 XOR cracked by Grover!"
    raw_ct = bytes.fromhex(xor_encrypt_hex(msg, 0x4D)["ciphertext_hex"])
    b64_ct = base64.b64encode(raw_ct).decode()
    res_b64 = run_ciphertext_only_grover_attack(b64_ct, cipher_type="auto", shots=512)
    assert res_b64["success"] is True
    assert res_b64["recovered_key_int"] == 0x4D
    assert res_b64["decrypted_plaintext"] == msg


def test_16bit_grover_qspn_coa_and_kpa():
    """Verify 16-bit (65,536-key, 17-qubit, 201-iteration) Qiskit Grover cracking."""
    msg = "OBSIDIAN breaks 16-bit symmetric ciphers with 17 qubits!"
    enc = encrypt_message(msg, key_bits=16, key_int=48219, mode="ctr")
    assert enc["keyspace_size"] == 65536

    # Ciphertext-only blind attack on 16-bit token
    coa = run_ciphertext_only_grover_attack(enc["encrypted_token"], cipher_type="auto", shots=512)
    assert coa["success"] is True
    assert coa["confidence"] == "HIGH"
    assert coa["recovered_key_int"] == 48219
    assert coa["decrypted_plaintext"] == msg
    assert coa["top_measured_probability"] > 0.90
    assert coa["num_qubits"] == 17
    assert coa["iterations_used"] == 201

    # Known-plaintext 16-bit attack
    kpa = run_grover_attack(
        key_bits=16,
        known_plaintext_block=enc["known_plaintext_block"],
        known_ciphertext_block=enc["known_ciphertext_block"],
        ciphertext_hex=enc["ciphertext_hex"],
        nonce=enc["nonce"],
        mode="ctr",
        original_byte_length=enc["original_byte_length"],
        shots=512,
    )
    assert kpa["success"] is True
    assert kpa["recovered_key_int"] == 48219
    assert kpa["decrypted_plaintext"] == msg


def test_repeating_xor_and_vigenere_batched_grover():
    """Verify Multi-Byte Repeating-Key XOR and Vigenère multi-circuit quantum crackers."""
    import base64
    from backend.quantum.classical_grover import repeating_xor_encrypt_hex, vigenere_transform

    # 1. Multi-Byte Repeating-Key XOR (Hex + Base64)
    msg_rx = "Quantum circuits break repeating-key XOR by running parallel Grover oracles on every single key byte!"
    rx = repeating_xor_encrypt_hex(msg_rx, "OBSIDIAN")
    r_hex = run_ciphertext_only_grover_attack(rx["ciphertext_hex"], cipher_type="auto", shots=512)
    assert r_hex["success"] is True
    assert r_hex["detected_cipher"] == "repeating_xor"
    assert r_hex["recovered_key_str"] == "OBSIDIAN"
    assert r_hex["circuits_executed"] == 8
    assert r_hex["decrypted_plaintext"] == msg_rx

    b64_rx = base64.b64encode(bytes.fromhex(rx["ciphertext_hex"])).decode()
    r_b64 = run_ciphertext_only_grover_attack(b64_rx, cipher_type="auto", shots=256)
    assert r_b64["recovered_key_str"] == "OBSIDIAN"
    assert r_b64["decrypted_plaintext"] == msg_rx

    dec_rx = decrypt_pasted_ciphertext(rx["ciphertext_hex"], key_str="OBSIDIAN", cipher_type="repeating_xor")
    assert dec_rx["plaintext"] == msg_rx

    # 2. Vigenère Cipher (7-letter keyword QUANTUM)
    msg_vg = "Quantum computers apply amplitude amplification across every column of a Vigenere ciphertext to recover the full secret keyword!"
    vg_ct = vigenere_transform(msg_vg, "QUANTUM", decrypt=False)
    r_vg = run_ciphertext_only_grover_attack(vg_ct, cipher_type="auto", shots=512)
    assert r_vg["success"] is True
    assert r_vg["detected_cipher"] == "vigenere"
    assert r_vg["recovered_key_str"] == "QUANTUM"
    assert r_vg["circuits_executed"] == 7
    assert r_vg["decrypted_plaintext"] == msg_vg

    dec_vg = decrypt_pasted_ciphertext(vg_ct, key_str="QUANTUM", cipher_type="vigenere")
    assert dec_vg["plaintext"] == msg_vg
