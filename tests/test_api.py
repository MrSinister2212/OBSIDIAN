"""End-to-end FastAPI integration tests covering all HTTP routes and static UI assets."""

from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_health_and_frontend_assets():
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert "qiskit_version" in body

    assert client.get("/").status_code == 200
    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
    fav = client.get("/favicon.svg")
    assert fav.status_code == 200
    assert "image/svg+xml" in fav.headers.get("content-type", "")
    assert b"<svg" in fav.content[:200]


def test_symmetric_and_grover_endpoints():
    enc = client.post(
        "/api/symmetric/encrypt",
        json={"plaintext": "API Grover Test", "key_bits": 4, "key_int": 13, "mode": "ctr"},
    )
    assert enc.status_code == 200
    ed = enc.json()

    dec = client.post(
        "/api/symmetric/decrypt",
        json={
            "ciphertext_hex": ed["ciphertext_hex"],
            "key_bits": 4,
            "key_int": 13,
            "nonce": ed["nonce"],
            "mode": "ctr",
            "original_byte_length": ed["original_byte_length"],
        },
    )
    assert dec.status_code == 200
    assert dec.json()["plaintext"] == "API Grover Test"

    atk = client.post(
        "/api/symmetric/grover-attack",
        json={
            "key_bits": 4,
            "known_plaintext_block": ed["known_plaintext_block"],
            "known_ciphertext_block": ed["known_ciphertext_block"],
            "ciphertext_hex": ed["ciphertext_hex"],
            "nonce": ed["nonce"],
            "mode": "ctr",
            "original_byte_length": ed["original_byte_length"],
            "shots": 256,
        },
    )
    assert atk.status_code == 200
    ad = atk.json()
    assert ad["success"] is True
    assert ad["recovered_key_int"] == 13
    assert ad["decrypted_plaintext"] == "API Grover Test"


def test_bb84_endpoints():
    sim = client.post("/api/bb84/simulate", json={"num_qubits": 48, "eve_present": False, "seed": 7})
    assert sim.status_code == 200
    sd = sim.json()
    assert sd["status"] == "SECURE"

    enc = client.post("/api/bb84/encrypt", json={"plaintext": "BB84 API", "key_bits_str": sd["alice_key_bits"]})
    assert enc.status_code == 200
    dec = client.post(
        "/api/bb84/decrypt",
        json={"ciphertext_hex": enc.json()["ciphertext_hex"], "key_bits_str": sd["bob_key_bits"]},
    )
    assert dec.status_code == 200
    assert dec.json()["plaintext"] == "BB84 API"


def test_qotp_endpoints():
    st = client.post("/api/qotp/state", json={"preset": "plus", "key_x": 1, "key_z": 0, "shots": 256})
    assert st.status_code == 200
    assert st.json()["decrypted"]["fidelity_to_original"] > 0.999

    enc = client.post("/api/qotp/text/encrypt", json={"plaintext": "QOTP API", "wrong_key_test": True, "shots": 128})
    assert enc.status_code == 200
    ed = enc.json()
    dec = client.post(
        "/api/qotp/text/decrypt",
        json={"ciphertext_hex": ed["ciphertext_hex"], "key_hex": ed["key_hex"], "num_bits": ed["num_qubits_total"]},
    )
    assert dec.status_code == 200
    assert dec.json()["plaintext"] == "QOTP API"


def test_rsa_and_shor_endpoints():
    kg = client.post("/api/rsa/keygen", json={"p": 7, "q": 11})
    assert kg.status_code == 200
    kd = kg.json()

    enc = client.post("/api/rsa/encrypt", json={"plaintext": "Shor API!", "e": kd["e"], "n": kd["n"]})
    assert enc.status_code == 200
    ed = enc.json()

    shor = client.post(
        "/api/rsa/shor-attack",
        json={
            "n": kd["n"],
            "e": kd["e"],
            "shots": 512,
            "ciphertext_blocks": ed["ciphertext_blocks"],
            "chunk_bits": ed["chunk_bits"],
            "original_byte_length": ed["original_byte_length"],
        },
    )
    assert shor.status_code == 200
    sd = shor.json()
    assert sd["success"] is True
    assert sd["decrypted_plaintext"] == "Shor API!"


def test_invalid_inputs_return_400():
    # Composite number passed as prime p to RSA keygen
    r = client.post("/api/rsa/keygen", json={"p": 9, "q": 11})
    assert r.status_code == 400
    # Prime modulus passed to Shor's algorithm
    r2 = client.post("/api/rsa/shor-attack", json={"n": 17})
    assert r2.status_code == 400


def test_paste_any_ciphertext_bruteforce_and_rsa_token_endpoints():
    # 1. Encrypt Q-SPN -> take ONLY encrypted_token -> blind Grover brute-force endpoint
    enc = client.post(
        "/api/symmetric/encrypt",
        json={"plaintext": "Blind Grover endpoint test!", "key_bits": 5, "key_int": 23, "mode": "ctr"},
    )
    assert enc.status_code == 200
    token = enc.json()["encrypted_token"]

    bf = client.post(
        "/api/symmetric/grover-bruteforce",
        json={"ciphertext_input": token, "cipher_type": "auto", "shots": 256},
    )
    assert bf.status_code == 200
    bd = bf.json()
    assert bd["success"] is True
    assert bd["recovered_key_int"] == 23
    assert bd["decrypted_plaintext"] == "Blind Grover endpoint test!"

    # 2. Classic encrypt XOR -> blind brute-force -> standalone decrypt-pasted
    xenc = client.post(
        "/api/symmetric/encrypt-classic",
        json={"plaintext": "XOR cipher via API test!", "cipher": "xor_hex", "key_int": 77},
    )
    assert xenc.status_code == 200
    xhex = xenc.json()["ciphertext_hex"]

    xbf = client.post(
        "/api/symmetric/grover-bruteforce",
        json={"ciphertext_input": xhex, "cipher_type": "auto", "shots": 256},
    )
    assert xbf.status_code == 200
    assert xbf.json()["recovered_key_int"] == 77
    assert xbf.json()["decrypted_plaintext"] == "XOR cipher via API test!"

    sdec = client.post(
        "/api/symmetric/decrypt-pasted",
        json={"ciphertext_input": token, "key_int": 23},
    )
    assert sdec.status_code == 200
    assert sdec.json()["plaintext"] == "Blind Grover endpoint test!"

    # 3. RSA token paste-only cracking via Shor
    kg = client.post("/api/rsa/keygen", json={"p": 7, "q": 11}).json()
    renc = client.post("/api/rsa/encrypt", json={"plaintext": "RSA Paste!", "e": kg["e"], "n": kg["n"]}).json()
    shor = client.post(
        "/api/rsa/shor-attack",
        json={"encrypted_token": renc["encrypted_token"], "shots": 512},
    )
    assert shor.status_code == 200
    sd = shor.json()
    assert sd["success"] is True
    assert sd["recovered_d"] == kg["d"]
    assert sd["decrypted_plaintext"] == "RSA Paste!"


def test_upgrade1_16bit_repeating_xor_and_vigenere_api():
    # 16-bit Q-SPN encrypt + blind Grover crack
    enc16 = client.post(
        "/api/symmetric/encrypt",
        json={"plaintext": "16-bit API quantum crack!", "key_bits": 16, "key_int": 55101, "mode": "ctr"},
    )
    assert enc16.status_code == 200
    bf16 = client.post(
        "/api/symmetric/grover-bruteforce",
        json={"ciphertext_input": enc16.json()["encrypted_token"], "shots": 256},
    )
    assert bf16.status_code == 200
    assert bf16.json()["recovered_key_int"] == 55101
    assert bf16.json()["decrypted_plaintext"] == "16-bit API quantum crack!"

    # Repeating-Key XOR encrypt + blind Grover crack + standalone decrypt
    msg_rx = "Multi-byte XOR keys crack cleanly via batched Grover circuits over every key column!"
    erx = client.post(
        "/api/symmetric/encrypt-classic",
        json={"plaintext": msg_rx, "cipher": "repeating_xor", "key_str": "CIPHER"},
    )
    assert erx.status_code == 200
    bfrx = client.post(
        "/api/symmetric/grover-bruteforce",
        json={"ciphertext_input": erx.json()["ciphertext_hex"], "shots": 256},
    )
    assert bfrx.status_code == 200
    assert bfrx.json()["recovered_key_str"] == "CIPHER"
    assert bfrx.json()["decrypted_plaintext"] == msg_rx

    drx = client.post(
        "/api/symmetric/decrypt-pasted",
        json={"ciphertext_input": erx.json()["ciphertext_hex"], "key_str": "CIPHER", "cipher_type": "repeating_xor"},
    )
    assert drx.status_code == 200
    assert drx.json()["plaintext"] == msg_rx

    # Vigenère encrypt + blind Grover crack + standalone decrypt
    msg_vg = "Quantum computers apply amplitude amplification across every column of a Vigenere ciphertext to recover the full keyword!"
    evg = client.post(
        "/api/symmetric/encrypt-classic",
        json={"plaintext": msg_vg, "cipher": "vigenere", "key_str": "QUANTUM"},
    )
    assert evg.status_code == 200
    bfvg = client.post(
        "/api/symmetric/grover-bruteforce",
        json={"ciphertext_input": evg.json()["ciphertext_text"], "shots": 256},
    )
    assert bfvg.status_code == 200
    assert bfvg.json()["recovered_key_str"] == "QUANTUM"
    assert bfvg.json()["decrypted_plaintext"] == msg_vg
