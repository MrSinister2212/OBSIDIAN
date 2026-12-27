"""Pydantic request and response schemas for the QuantumEncryptor API."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


# --- Shared Circuit Serialization ---

class CircuitGate(BaseModel):
    step: int
    name: str
    label: str
    qubits: List[int]
    clbits: List[int] = Field(default_factory=list)
    params: List[str] = Field(default_factory=list)
    category: str = "single"  # single, control, multi, measure, barrier, unitary, reset


class CircuitRepresentation(BaseModel):
    name: str
    num_qubits: int
    num_clbits: int
    depth: int
    gate_count: int
    qubit_labels: List[str]
    gates: List[CircuitGate]
    ascii_diagram: str
    qasm: str
    truncated: bool = False
    note: Optional[str] = None


# --- Module 1: Symmetric Cipher + Grover's Brute-Force ---

class SymmetricEncryptRequest(BaseModel):
    plaintext: str = Field(..., min_length=1, max_length=2000)
    key_bits: int = Field(5, ge=3, le=16, description="Key length in bits (3-16 for real-time quantum simulation)")
    key_int: Optional[int] = Field(None, ge=0, le=65535, description="Optional integer key in [0, 2^key_bits - 1]")
    mode: str = Field("ctr", pattern="^(ecb|ctr)$")


class SymmetricDecryptRequest(BaseModel):
    ciphertext_hex: str = Field(..., min_length=2)
    key_bits: int = Field(5, ge=3, le=16)
    key_int: int = Field(..., ge=0, le=65535)
    nonce: int = Field(0, ge=0)
    mode: str = Field("ctr", pattern="^(ecb|ctr)$")
    original_byte_length: int = Field(..., ge=1)


class GroverAttackRequest(BaseModel):
    key_bits: int = Field(5, ge=3, le=16)
    known_plaintext_block: int = Field(..., ge=0, le=65535)
    known_ciphertext_block: int = Field(..., ge=0, le=65535)
    ciphertext_hex: Optional[str] = None
    nonce: int = Field(0, ge=0)
    mode: str = Field("ctr", pattern="^(ecb|ctr)$")
    original_byte_length: Optional[int] = None
    shots: int = Field(1024, ge=64, le=8192)
    iterations: Optional[int] = Field(None, ge=1, le=250, description="Custom Grover iterations (defaults to optimal)")


class GroverBruteforceRequest(BaseModel):
    ciphertext_input: str = Field(..., min_length=2, max_length=8000)
    cipher_type: str = Field("auto", pattern="^(auto|qspn|xor_hex|repeating_xor|caesar|vigenere)$")
    key_bits: int = Field(5, ge=3, le=16)
    mode: str = Field("ctr", pattern="^(ecb|ctr)$")
    nonce: Optional[int] = Field(None, ge=0)
    known_crib: Optional[str] = Field(None, max_length=128)
    key_len: Optional[int] = Field(None, ge=2, le=16)
    shots: int = Field(1024, ge=64, le=8192)
    iterations: Optional[int] = Field(None, ge=1, le=250)


class StandaloneDecryptRequest(BaseModel):
    ciphertext_input: str = Field(..., min_length=1, max_length=8000)
    key_int: Optional[int] = Field(None, ge=0, le=65535)
    key_str: Optional[str] = Field(None, max_length=64)
    cipher_type: str = Field("auto", pattern="^(auto|qspn|xor_hex|repeating_xor|caesar|vigenere)$")
    key_bits: int = Field(5, ge=3, le=16)
    mode: str = Field("ctr", pattern="^(ecb|ctr)$")
    nonce: int = Field(0, ge=0)


class ClassicEncryptRequest(BaseModel):
    plaintext: str = Field(..., min_length=1, max_length=2000)
    cipher: str = Field(..., pattern="^(xor_hex|repeating_xor|caesar|vigenere)$")
    key_int: Optional[int] = Field(None, ge=0, le=255)
    key_str: Optional[str] = Field(None, max_length=64)


# --- Module 2: BB84 Quantum Key Distribution + OTP ---

class BB84SimulateRequest(BaseModel):
    num_qubits: int = Field(32, ge=8, le=128)
    eve_present: bool = Field(False)
    eve_intercept_rate: float = Field(1.0, ge=0.0, le=1.0)
    sample_fraction: float = Field(0.25, ge=0.1, le=0.5)
    qber_threshold: float = Field(0.11, ge=0.01, le=0.5)
    seed: Optional[int] = None


class BB84EncryptRequest(BaseModel):
    plaintext: str = Field(..., min_length=1, max_length=2000)
    key_bits_str: str = Field(..., min_length=4, pattern="^[01]+$")


class BB84DecryptRequest(BaseModel):
    ciphertext_hex: str = Field(..., min_length=2)
    key_bits_str: str = Field(..., min_length=4, pattern="^[01]+$")


# --- Module 3: Quantum One-Time Pad (QOTP) ---

class QOTPStateRequest(BaseModel):
    preset: str = Field("plus", pattern="^(zero|one|plus|minus|plus_i|minus_i|custom)$")
    theta: float = Field(1.57079632679, ge=0.0, le=3.14159265359)
    phi: float = Field(0.0, ge=0.0, le=6.28318530718)
    key_x: Optional[int] = Field(None, ge=0, le=1)
    key_z: Optional[int] = Field(None, ge=0, le=1)
    decrypt_key_x: Optional[int] = Field(None, ge=0, le=1)
    decrypt_key_z: Optional[int] = Field(None, ge=0, le=1)
    shots: int = Field(1024, ge=64, le=8192)


class QOTPTextRequest(BaseModel):
    plaintext: str = Field(..., min_length=1, max_length=64)
    key_hex: Optional[str] = None
    wrong_key_test: bool = Field(False)
    shots: int = Field(512, ge=32, le=4096)


class QOTPDecryptTextRequest(BaseModel):
    ciphertext_hex: str = Field(..., min_length=2)
    key_hex: str = Field(..., min_length=2)
    num_bits: int = Field(..., ge=1)


# --- Module 4: Up to 16-Bit RSA + Iterative QPE (IQPE) Shor Factoring ---

class RSAKeygenRequest(BaseModel):
    p: int = Field(101, ge=3, le=21845)
    q: int = Field(103, ge=3, le=21845)
    e: Optional[int] = Field(None, ge=3)


class RSAEncryptRequest(BaseModel):
    plaintext: str = Field(..., min_length=1, max_length=500)
    e: int = Field(..., ge=3)
    n: int = Field(..., ge=15, le=65535)


class RSADecryptRequest(BaseModel):
    ciphertext_blocks: List[int] = Field(..., min_length=1)
    d: int = Field(..., ge=1)
    n: int = Field(..., ge=15, le=65535)
    chunk_bits: int = Field(..., ge=3, le=8)
    original_byte_length: int = Field(..., ge=1)


class ShorAttackRequest(BaseModel):
    n: Optional[int] = Field(None, ge=15, le=65535)
    e: Optional[int] = Field(None, ge=3)
    a: Optional[int] = Field(None, ge=2)
    shots: int = Field(512, ge=16, le=8192)
    algorithm: str = Field("iqpe", pattern="^(iqpe|qpe)$")
    ciphertext_blocks: Optional[List[int]] = None
    chunk_bits: Optional[int] = None
    original_byte_length: Optional[int] = None
    encrypted_token: Optional[str] = None


# --- Module 5: 6-Qubit QNN Classifier & Multi-Layer Onion Peeler ---

class QNNTrainRequest(BaseModel):
    samples_per_class: int = Field(30, ge=12, le=60)
    max_iter: int = Field(35, ge=10, le=80)
    seed: Optional[int] = Field(None, ge=0, le=999999)


class QNNClassifyRequest(BaseModel):
    text_input: str = Field(..., min_length=2, max_length=12000)


class MultiLayerSpec(BaseModel):
    type: str = Field(..., pattern="^(caesar|vigenere|xor_single|xor_repeating|qspn|base64|hex)$")
    key: Optional[Any] = None
    key_bits: int = Field(6, ge=3, le=16)


class MultiLayerEncryptRequest(BaseModel):
    plaintext: str = Field(..., min_length=4, max_length=2000)
    layers: List[MultiLayerSpec] = Field(..., min_length=1, max_length=6)


class MultiLayerCrackRequest(BaseModel):
    ciphertext_input: str = Field(..., min_length=2, max_length=16000)
    max_layers: int = Field(6, ge=1, le=8)
    shots: int = Field(512, ge=64, le=4096)


# --- Module 6: Real AES-256-GCM (EOE1.) Grover Wordlist / PIN Cracker ---

class AESGCMEncryptRequest(BaseModel):
    plaintext: str = Field(..., min_length=1, max_length=4000)
    passphrase: str = Field(..., min_length=1, max_length=256)
    iterations: int = Field(10000, ge=1000, le=1000000)
    key_bits: int = Field(256, ge=128, le=256)


class AESGCMDecryptRequest(BaseModel):
    ciphertext_token: str = Field(..., min_length=10, max_length=16000)
    passphrase: str = Field(..., min_length=1, max_length=256)


class AESGCMInspectRequest(BaseModel):
    ciphertext_token: str = Field(..., min_length=10, max_length=16000)


class AESGCMGroverCrackRequest(BaseModel):
    ciphertext_token: str = Field(..., min_length=10, max_length=16000)
    attack_mode: str = Field("wordlist_256", pattern="^(wordlist_256|wordlist_1024|pin3|pin4|custom_wordlist)$")
    custom_wordlist: Optional[str] = Field(None, max_length=65536)
    shots: int = Field(512, ge=64, le=4096)
    iterations: Optional[int] = Field(None, ge=1, le=200)


# --- Module 7: Production Quantum-Safe AES-256-GCM Vault ---

class VaultQRNGKeyRequest(BaseModel):
    seed: Optional[int] = Field(None, ge=0, le=999999)


class VaultPassphraseRequest(BaseModel):
    style: str = Field("base64_256", pattern="^(base64_256|alnum_32|diceware_8)$")
    seed: Optional[int] = Field(None, ge=0, le=999999)


class VaultBB84KeyRequest(BaseModel):
    num_qubits: int = Field(96, ge=32, le=128)
    eve_present: bool = Field(False)
    eve_intercept_rate: float = Field(1.0, ge=0.0, le=1.0)
    qber_threshold: float = Field(0.11, ge=0.01, le=0.5)
    seed: Optional[int] = Field(None, ge=0, le=999999)


class VaultAuditRequest(BaseModel):
    key_mode: str = Field("pbkdf2_passphrase", pattern="^(qrng_raw|bb84_qkd|pbkdf2_passphrase)$")
    passphrase: Optional[str] = Field(None, max_length=512)
    bb84_bits_len: Optional[int] = Field(None, ge=0, le=4096)
    iterations: int = Field(600000, ge=1000, le=1000000)


class VaultEncryptRequest(BaseModel):
    key_mode: str = Field("qrng_raw", pattern="^(qrng_raw|bb84_qkd|pbkdf2_passphrase)$")
    payload_type: str = Field("text", pattern="^(text|file)$")
    plaintext: Optional[str] = Field(None, max_length=500000)
    file_b64: Optional[str] = Field(None, max_length=3500000)
    filename: Optional[str] = Field(None, max_length=160)
    mime_type: Optional[str] = Field(None, max_length=128)
    key_input: Optional[str] = Field(None, max_length=256)
    passphrase: Optional[str] = Field(None, max_length=512)
    iterations: int = Field(600000, ge=10000, le=1000000)
    bb84_key_bits: Optional[str] = Field(None, max_length=4096)
    bb84_num_qubits: int = Field(96, ge=32, le=128)
    bb84_eve_present: bool = Field(False)
    bb84_eve_rate: float = Field(1.0, ge=0.0, le=1.0)
    bb84_qber_threshold: float = Field(0.11, ge=0.01, le=0.5)
    aad: Optional[str] = Field(None, max_length=1024)
    output_format: str = Field("obv1", pattern="^(obv1|eoe1)$")
    seed: Optional[int] = Field(None, ge=0, le=999999)


class VaultDecryptRequest(BaseModel):
    ciphertext_token: str = Field(..., min_length=10, max_length=4000000)
    key_input: Optional[str] = Field(None, max_length=256)
    passphrase: Optional[str] = Field(None, max_length=512)
    bb84_key_bits: Optional[str] = Field(None, max_length=4096)
    aad: Optional[str] = Field(None, max_length=1024)


class VaultTokenRequest(BaseModel):
    ciphertext_token: str = Field(..., min_length=10, max_length=4000000)
