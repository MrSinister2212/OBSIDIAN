"""FastAPI application serving the QuantumEncryptor Lab API and interactive Web UI."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
import qiskit
import qiskit_aer

from backend.quantum.aes_gcm_grover import (
    decrypt_eoe1_aes_gcm,
    encrypt_eoe1_aes_gcm,
    inspect_eoe1_token,
    run_aes_gcm_grover_attack,
)
from backend.quantum.bb84_qkd import bb84_decrypt_text, bb84_encrypt_text, run_bb84_simulation
from backend.quantum.classical_grover import repeating_xor_encrypt_hex, vigenere_transform
from backend.quantum.multilayer_peeler import encrypt_multilayer, run_qnn_multilayer_crack
from backend.quantum.qnn_classifier import classify_with_qnn, get_qnn_status, train_qnn_model
from backend.quantum.qotp import run_qotp_state_protocol, run_qotp_text_decrypt, run_qotp_text_encrypt
from backend.quantum.quantum_safe_vault import (
    evaluate_post_quantum_strength,
    generate_bb84_vault_key,
    generate_qrng_256bit_key,
    generate_quantum_passphrase,
    vault_decrypt,
    vault_encrypt,
    vault_inspect_token,
    vault_tamper_ciphertext,
)
from backend.quantum.rsa_shor import generate_rsa_keys, rsa_decrypt_text, rsa_encrypt_text, run_shor_attack
from backend.quantum.symmetric_grover import (
    caesar_shift_text,
    decrypt_message,
    decrypt_pasted_ciphertext,
    encrypt_message,
    run_ciphertext_only_grover_attack,
    run_grover_attack,
    xor_encrypt_hex,
)
from backend.schemas import (
    AESGCMDecryptRequest,
    AESGCMEncryptRequest,
    AESGCMGroverCrackRequest,
    AESGCMInspectRequest,
    BB84DecryptRequest,
    BB84EncryptRequest,
    BB84SimulateRequest,
    ClassicEncryptRequest,
    GroverAttackRequest,
    GroverBruteforceRequest,
    MultiLayerCrackRequest,
    MultiLayerEncryptRequest,
    QNNClassifyRequest,
    QNNTrainRequest,
    QOTPDecryptTextRequest,
    QOTPStateRequest,
    QOTPTextRequest,
    RSADecryptRequest,
    RSAEncryptRequest,
    RSAKeygenRequest,
    ShorAttackRequest,
    StandaloneDecryptRequest,
    SymmetricDecryptRequest,
    SymmetricEncryptRequest,
    VaultAuditRequest,
    VaultBB84KeyRequest,
    VaultDecryptRequest,
    VaultEncryptRequest,
    VaultPassphraseRequest,
    VaultQRNGKeyRequest,
    VaultTokenRequest,
)

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"

app = FastAPI(
    title="OBSIDIAN — Quantum Cryptography & Cryptanalysis API",
    description="Interactive Quantum Cryptography & Quantum Circuit Cryptanalysis Platform powered by Qiskit.",
    version="2.7.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def disable_static_cache(request: Request, call_next):
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "qiskit_version": qiskit.__version__,
        "qiskit_aer_version": qiskit_aer.__version__,
        "modules": [
            "symmetric_grover",
            "bb84_qkd",
            "qotp",
            "rsa_shor",
            "qnn_multilayer",
            "aes_gcm_grover",
            "quantum_safe_vault",
        ],
    }


# --- Module 1: Symmetric Cipher + Grover's Algorithm ---

@app.post("/api/symmetric/encrypt")
def api_symmetric_encrypt(req: SymmetricEncryptRequest) -> Dict[str, Any]:
    try:
        return encrypt_message(
            plaintext=req.plaintext,
            key_bits=req.key_bits,
            key_int=req.key_int,
            mode=req.mode,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/symmetric/decrypt")
def api_symmetric_decrypt(req: SymmetricDecryptRequest) -> Dict[str, Any]:
    try:
        return decrypt_message(
            ciphertext_hex=req.ciphertext_hex,
            key_bits=req.key_bits,
            key_int=req.key_int,
            nonce=req.nonce,
            mode=req.mode,
            original_byte_length=req.original_byte_length,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/symmetric/grover-attack")
def api_grover_attack(req: GroverAttackRequest) -> Dict[str, Any]:
    try:
        return run_grover_attack(
            key_bits=req.key_bits,
            known_plaintext_block=req.known_plaintext_block,
            known_ciphertext_block=req.known_ciphertext_block,
            ciphertext_hex=req.ciphertext_hex,
            nonce=req.nonce,
            mode=req.mode,
            original_byte_length=req.original_byte_length,
            shots=req.shots,
            iterations=req.iterations,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/symmetric/grover-bruteforce")
def api_grover_bruteforce(req: GroverBruteforceRequest) -> Dict[str, Any]:
    try:
        return run_ciphertext_only_grover_attack(
            ciphertext_input=req.ciphertext_input,
            cipher_type=req.cipher_type,
            key_bits=req.key_bits,
            mode=req.mode,
            nonce=req.nonce,
            known_crib=req.known_crib,
            shots=req.shots,
            iterations=req.iterations,
            key_len=req.key_len,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/symmetric/decrypt-pasted")
def api_decrypt_pasted(req: StandaloneDecryptRequest) -> Dict[str, Any]:
    try:
        return decrypt_pasted_ciphertext(
            ciphertext_input=req.ciphertext_input,
            key_int=req.key_int,
            key_str=req.key_str,
            cipher_type=req.cipher_type,
            key_bits=req.key_bits,
            mode=req.mode,
            nonce=req.nonce,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/symmetric/encrypt-classic")
def api_encrypt_classic(req: ClassicEncryptRequest) -> Dict[str, Any]:
    import secrets as _secrets

    try:
        if req.cipher == "xor_hex":
            k = req.key_int if req.key_int is not None else (_secrets.randbelow(255) + 1)
            return xor_encrypt_hex(req.plaintext, k)
        if req.cipher == "repeating_xor":
            key_str = (req.key_str or "").strip() or "OBSIDIAN"
            return repeating_xor_encrypt_hex(req.plaintext, key_str)
        if req.cipher == "vigenere":
            kw = "".join(ch.upper() for ch in (req.key_str or "") if ch.isalpha()) or "QUANTUM"
            ct = vigenere_transform(req.plaintext, kw, decrypt=False)
            return {
                "cipher": "vigenere",
                "key_str": kw,
                "key_length": len(kw),
                "key_bits": len(kw) * 5,
                "ciphertext_text": ct,
            }
        k = (req.key_int % 26) if req.key_int is not None else (_secrets.randbelow(25) + 1)
        ct = caesar_shift_text(req.plaintext, k)
        return {
            "cipher": "caesar",
            "key_bits": 5,
            "key_int": k,
            "key_binary": format(k, "05b"),
            "key_hex": f"ROT-{k}",
            "ciphertext_text": ct,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- Module 2: BB84 QKD + OTP ---

@app.post("/api/bb84/simulate")
def api_bb84_simulate(req: BB84SimulateRequest) -> Dict[str, Any]:
    try:
        return run_bb84_simulation(
            num_qubits=req.num_qubits,
            eve_present=req.eve_present,
            eve_intercept_rate=req.eve_intercept_rate,
            sample_fraction=req.sample_fraction,
            qber_threshold=req.qber_threshold,
            seed=req.seed,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/bb84/encrypt")
def api_bb84_encrypt(req: BB84EncryptRequest) -> Dict[str, Any]:
    try:
        return bb84_encrypt_text(plaintext=req.plaintext, key_bits_str=req.key_bits_str)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/bb84/decrypt")
def api_bb84_decrypt(req: BB84DecryptRequest) -> Dict[str, Any]:
    try:
        return bb84_decrypt_text(ciphertext_hex=req.ciphertext_hex, key_bits_str=req.key_bits_str)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- Module 3: Quantum One-Time Pad (QOTP) ---

@app.post("/api/qotp/state")
def api_qotp_state(req: QOTPStateRequest) -> Dict[str, Any]:
    try:
        return run_qotp_state_protocol(
            preset=req.preset,
            theta=req.theta,
            phi=req.phi,
            key_x=req.key_x,
            key_z=req.key_z,
            decrypt_key_x=req.decrypt_key_x,
            decrypt_key_z=req.decrypt_key_z,
            shots=req.shots,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/qotp/text/encrypt")
def api_qotp_text_encrypt(req: QOTPTextRequest) -> Dict[str, Any]:
    try:
        return run_qotp_text_encrypt(
            plaintext=req.plaintext,
            key_hex=req.key_hex,
            wrong_key_test=req.wrong_key_test,
            shots=req.shots,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/qotp/text/decrypt")
def api_qotp_text_decrypt(req: QOTPDecryptTextRequest) -> Dict[str, Any]:
    try:
        return run_qotp_text_decrypt(
            ciphertext_hex=req.ciphertext_hex,
            key_hex=req.key_hex,
            num_bits=req.num_bits,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- Module 4: Small-Key RSA + Shor's Algorithm ---

@app.post("/api/rsa/keygen")
def api_rsa_keygen(req: RSAKeygenRequest) -> Dict[str, Any]:
    try:
        return generate_rsa_keys(p=req.p, q=req.q, e=req.e)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/rsa/encrypt")
def api_rsa_encrypt(req: RSAEncryptRequest) -> Dict[str, Any]:
    try:
        return rsa_encrypt_text(plaintext=req.plaintext, e=req.e, n=req.n)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/rsa/decrypt")
def api_rsa_decrypt(req: RSADecryptRequest) -> Dict[str, Any]:
    try:
        return rsa_decrypt_text(
            ciphertext_blocks=req.ciphertext_blocks,
            d=req.d,
            n=req.n,
            chunk_bits=req.chunk_bits,
            original_byte_length=req.original_byte_length,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/rsa/shor-attack")
def api_shor_attack(req: ShorAttackRequest) -> Dict[str, Any]:
    try:
        return run_shor_attack(
            n=req.n,
            e=req.e,
            a=req.a,
            shots=req.shots,
            ciphertext_blocks=req.ciphertext_blocks,
            chunk_bits=req.chunk_bits,
            original_byte_length=req.original_byte_length,
            encrypted_token=req.encrypted_token,
            algorithm=req.algorithm,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- Module 5: 6-Qubit QNN Classifier & Multi-Layer Onion Peeler ---

@app.get("/api/qnn/status")
def api_qnn_status() -> Dict[str, Any]:
    return get_qnn_status()


@app.post("/api/qnn/train")
def api_qnn_train(req: QNNTrainRequest) -> Dict[str, Any]:
    import secrets as _secrets

    try:
        seed = req.seed if req.seed is not None else _secrets.randbelow(900000) + 100
        return train_qnn_model(
            samples_per_class=req.samples_per_class,
            max_iter=req.max_iter,
            seed=seed,
            save_to_disk=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/qnn/classify")
def api_qnn_classify(req: QNNClassifyRequest) -> Dict[str, Any]:
    try:
        return classify_with_qnn(text_input=req.text_input, include_circuit=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/qnn/multilayer/encrypt")
def api_multilayer_encrypt(req: MultiLayerEncryptRequest) -> Dict[str, Any]:
    try:
        layer_dicts = [layer.model_dump() for layer in req.layers]
        return encrypt_multilayer(plaintext=req.plaintext, layers=layer_dicts)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/qnn/multilayer/crack")
def api_multilayer_crack(req: MultiLayerCrackRequest) -> Dict[str, Any]:
    try:
        return run_qnn_multilayer_crack(
            ciphertext_input=req.ciphertext_input,
            max_layers=req.max_layers,
            shots=req.shots,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- Module 6: Real AES-256-GCM (EOE1.) Grover Wordlist / PIN Cracker ---

@app.post("/api/aes-gcm/encrypt")
def api_aes_gcm_encrypt(req: AESGCMEncryptRequest) -> Dict[str, Any]:
    try:
        return encrypt_eoe1_aes_gcm(
            plaintext=req.plaintext,
            passphrase=req.passphrase,
            iterations=req.iterations,
            key_bits=req.key_bits,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/aes-gcm/decrypt")
def api_aes_gcm_decrypt(req: AESGCMDecryptRequest) -> Dict[str, Any]:
    try:
        return decrypt_eoe1_aes_gcm(
            token_str=req.ciphertext_token,
            passphrase=req.passphrase,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/aes-gcm/inspect")
def api_aes_gcm_inspect(req: AESGCMInspectRequest) -> Dict[str, Any]:
    try:
        return inspect_eoe1_token(req.ciphertext_token)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/aes-gcm/grover-crack")
def api_aes_gcm_grover_crack(req: AESGCMGroverCrackRequest) -> Dict[str, Any]:
    try:
        return run_aes_gcm_grover_attack(
            ciphertext_token=req.ciphertext_token,
            attack_mode=req.attack_mode,
            custom_wordlist=req.custom_wordlist,
            shots=req.shots,
            iterations=req.iterations,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- Module 7: Production Quantum-Safe AES-256-GCM Vault ---

@app.post("/api/vault/qrng-key")
def api_vault_qrng_key(req: VaultQRNGKeyRequest) -> Dict[str, Any]:
    try:
        return generate_qrng_256bit_key(seed=req.seed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/vault/passphrase")
def api_vault_passphrase(req: VaultPassphraseRequest) -> Dict[str, Any]:
    try:
        return generate_quantum_passphrase(style=req.style, seed=req.seed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/vault/bb84-key")
def api_vault_bb84_key(req: VaultBB84KeyRequest) -> Dict[str, Any]:
    try:
        return generate_bb84_vault_key(
            num_qubits=req.num_qubits,
            eve_present=req.eve_present,
            eve_intercept_rate=req.eve_intercept_rate,
            qber_threshold=req.qber_threshold,
            seed=req.seed,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/vault/audit")
def api_vault_audit(req: VaultAuditRequest) -> Dict[str, Any]:
    try:
        return evaluate_post_quantum_strength(
            key_mode=req.key_mode,
            passphrase=req.passphrase,
            bb84_bits_len=req.bb84_bits_len,
            iterations=req.iterations,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/vault/encrypt")
def api_vault_encrypt(req: VaultEncryptRequest) -> Dict[str, Any]:
    try:
        return vault_encrypt(
            key_mode=req.key_mode,
            payload_type=req.payload_type,
            plaintext=req.plaintext,
            file_b64=req.file_b64,
            filename=req.filename,
            mime_type=req.mime_type,
            key_input=req.key_input,
            passphrase=req.passphrase,
            iterations=req.iterations,
            bb84_key_bits=req.bb84_key_bits,
            bb84_num_qubits=req.bb84_num_qubits,
            bb84_eve_present=req.bb84_eve_present,
            bb84_eve_rate=req.bb84_eve_rate,
            bb84_qber_threshold=req.bb84_qber_threshold,
            aad=req.aad,
            output_format=req.output_format,
            seed=req.seed,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/vault/decrypt")
def api_vault_decrypt(req: VaultDecryptRequest) -> Dict[str, Any]:
    try:
        return vault_decrypt(
            ciphertext_token=req.ciphertext_token,
            key_input=req.key_input,
            passphrase=req.passphrase,
            bb84_key_bits=req.bb84_key_bits,
            aad=req.aad,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/vault/inspect")
def api_vault_inspect(req: VaultTokenRequest) -> Dict[str, Any]:
    try:
        return vault_inspect_token(req.ciphertext_token)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/vault/tamper")
def api_vault_tamper(req: VaultTokenRequest) -> Dict[str, Any]:
    try:
        return vault_tamper_ciphertext(req.ciphertext_token)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# --- Frontend Static Serving ---

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/favicon.svg")
def serve_favicon_svg() -> FileResponse:
    svg_path = BASE_DIR / "obsidian_vector.svg"
    if not svg_path.exists():
        svg_path = FRONTEND_DIR / "obsidian_vector.svg"
    if not svg_path.exists():
        raise HTTPException(status_code=404, detail="Favicon obsidian_vector.svg not found.")
    return FileResponse(str(svg_path), media_type="image/svg+xml")


@app.get("/")
def serve_index() -> FileResponse:
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend index.html not found.")
    return FileResponse(str(index_path))
