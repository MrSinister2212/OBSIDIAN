"""Upgrade #5 (Part 1): 6-Qubit Variational Quantum Neural Network (QNN) Cipher Classifier.

Implements a genuine Qiskit Parameterized Quantum Circuit (PQC) trained to classify
any text/ciphertext layer into 7 cryptographic families:
  0: plaintext      — Natural readable English/UTF-8 text
  1: caesar         — Monoalphabetic Caesar / ROT-N shift text
  2: vigenere       — Polyalphabetic Vigenère keyword text
  3: xor_single     — Single-byte 8-bit XOR hex ciphertext
  4: xor_repeating  — Multi-byte Repeating-Key XOR hex ciphertext
  5: encoding       — Base64 or Hex-of-ASCII encoding wrapper
  6: qspn_block     — Q-SPN reversible block cipher (QSPN1 token or high-entropy block hex)

Architecture (6 Qubits, 3 Variational Layers with Data Re-Uploading):
  - Feature Map: RY(pi * x_i) angle encoding + CZ ring entanglement
  - Variational Ansatz: 3 layers of trainable RY(theta_a), RZ(theta_b) + CNOT ring + RY(0.5*pi*x_i)
  - Quantum Readout: 12 Pauli expectation observables (<Z_0..Z_5>, <Z_0 Z_1..Z_5 Z_0>) -> 7 logits
  - Verified bit-exact equivalence between fast vectorized training engine and Qiskit Statevector.
"""

from __future__ import annotations

import base64
import json
import math
from pathlib import Path
import random
import re
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from qiskit import QuantumCircuit, QuantumRegister
from qiskit.quantum_info import Statevector
from scipy.optimize import minimize

from backend.quantum.circuit_utils import serialize_circuit
from backend.quantum.classical_grover import (
    _index_of_coincidence,
    _normalized_hamming,
    repeating_xor_encrypt_hex,
    vigenere_transform,
)
from backend.quantum.symmetric_grover import (
    _clean_hex_string,
    _try_decode_base64,
    caesar_shift_text,
    encrypt_message,
    score_plaintext_bytes,
    xor_encrypt_hex,
)

QNN_CLASSES: List[str] = [
    "plaintext",
    "caesar",
    "vigenere",
    "xor_single",
    "xor_repeating",
    "encoding",
    "qspn_block",
]

QNN_CLASS_LABELS: Dict[str, str] = {
    "plaintext": "Plaintext (Readable)",
    "caesar": "Caesar / ROT-N Shift",
    "vigenere": "Vigenère Keyword Cipher",
    "xor_single": "Single-Byte XOR (8-bit)",
    "xor_repeating": "Repeating-Key XOR (Multi-Byte)",
    "encoding": "Base64 / Hex Encoding Layer",
    "qspn_block": "Q-SPN / High-Entropy Block Cipher",
}

FEATURE_NAMES: List[str] = [
    "Shannon Entropy",
    "Index of Coincidence",
    "Readability / XOR Linearity",
    "Hex / Block Format",
    "Base64 / Wrapper Signature",
    "Polyalphabetic Periodicity",
]

NUM_QUBITS = 6
NUM_LAYERS = 3
NUM_OBS = 12  # 6 single-qubit <Z_i> + 6 ring <Z_i Z_{i+1}>
NUM_CLASSES = len(QNN_CLASSES)
WEIGHTS_PATH = Path(__file__).resolve().parent / "qnn_weights.json"

# Precomputed Pauli-Z eigenvalues (+1 for bit 0, -1 for bit 1) for 6 qubits (64 basis states)
_BASIS_IDX = np.arange(1 << NUM_QUBITS, dtype=np.int32)
_Z_EIGS = np.array([1.0 - 2.0 * ((_BASIS_IDX >> q) & 1) for q in range(NUM_QUBITS)], dtype=np.float64)
_ZZ_EIGS = np.array([_Z_EIGS[q] * _Z_EIGS[(q + 1) % NUM_QUBITS] for q in range(NUM_QUBITS)], dtype=np.float64)
_OBS_EIGS = np.vstack([_Z_EIGS, _ZZ_EIGS])  # shape (12, 64)

# Precomputed bit-flip permutation tables for CNOT ring and CZ phase masks
_CZ_RING_SIGN = np.ones(1 << NUM_QUBITS, dtype=np.float64)
for _q in range(NUM_QUBITS):
    _q2 = (_q + 1) % NUM_QUBITS
    _both_one = ((_BASIS_IDX >> _q) & 1) & ((_BASIS_IDX >> _q2) & 1)
    _CZ_RING_SIGN[_both_one == 1] *= -1.0

_CNOT_PERMS: List[np.ndarray] = []
for _q in range(NUM_QUBITS):
    _t = (_q + 1) % NUM_QUBITS
    _ctrl_is_one = ((_BASIS_IDX >> _q) & 1) == 1
    _perm = _BASIS_IDX.copy()
    _perm[_ctrl_is_one] ^= (1 << _t)
    _CNOT_PERMS.append(_perm)

_QUBIT_ZERO_IDX = [np.flatnonzero(((_BASIS_IDX >> q) & 1) == 0) for q in range(NUM_QUBITS)]
_QUBIT_ONE_IDX = [np.flatnonzero(((_BASIS_IDX >> q) & 1) == 1) for q in range(NUM_QUBITS)]


# =============================================================================
# 1. CRYPTOGRAPHIC STATISTICAL FEATURE EXTRACTOR (6 NORMALIZED FEATURES)
# =============================================================================

def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: Dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    h = 0.0
    for c in counts.values():
        p = c / n
        h -= p * math.log2(p)
    return h


def _byte_ic(data: bytes) -> float:
    n = len(data)
    if n < 2:
        return 0.0
    counts: Dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


_QSPN_TOKEN_RE = re.compile(r"^QSPN1\.\d+\.(ctr|ecb)\.\d+\.\d+\.[0-9a-fA-F]+$")
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_STRICT_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_CLEAN_TEXT_PUNCT = set(" \n\r\t.,!?'-:;()/\"")
_CODE_TEXT_PUNCT = set(" \n\r\t.,!?'-:;()/\"_=|+#@[]")


def _classify_decoded_payload_structure(raw: bytes) -> Tuple[str, float]:
    """Classify whether decoded bytes match a genuine unencrypted inner cipher/plaintext structure.

    Returns (kind, quality_score):
      - 'qspn_token'   -> 0.99  (exact QSPN1.<bits>.<mode>... header)
      - 'pure_hex'     -> 0.96  (strict even-length [0-9a-fA-F]+)
      - 'clean_alpha'  -> 0.92..0.98 (readable English or zero-weird-char Caesar/Vigenère)
      - 'strict_b64'   -> 0.90  (strict Base64 wrapper without XOR-artifact punctuation)
      - 'clean_code'   -> 0.85  (printable technical/telemetry string with normal spaces)
      - 'none'         -> 0.0
    """
    if not raw or len(raw) < 4:
        return ("none", 0.0)
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return ("none", 0.0)

    if any((ord(c) < 32 and c not in "\n\r\t") or ord(c) == 127 or (0x80 <= ord(c) <= 0x9F) for c in text):
        return ("none", 0.0)

    stripped = text.strip()
    if not stripped:
        return ("none", 0.0)

    # 1. Exact QSPN1 public token
    if _QSPN_TOKEN_RE.match(stripped):
        return ("qspn_token", 0.99)

    # 2. Pure even-length hex string (e.g. Hex(XOR_hex) or XOR(inner_hex))
    if len(stripped) >= 8 and len(stripped) % 2 == 0 and " " not in stripped and _PURE_HEX_RE.match(stripped):
        if any(c.isdigit() for c in stripped) or len(stripped) >= 12:
            return ("pure_hex", 0.96)

    # 3. Clean alphabetic text (Plaintext, Caesar, or Vigenère) — ZERO weird XOR-artifact symbols!
    n = len(text)
    alpha_cnt = sum(1 for c in text if c.isalpha())
    space_cnt = text.count(" ")
    punct_cnt = sum(1 for c in text if c in _CLEAN_TEXT_PUNCT)
    weird_cnt = sum(1 for c in text if not (c.isalnum() or c in _CLEAN_TEXT_PUNCT))
    if weird_cnt == 0 and alpha_cnt >= 6 and (alpha_cnt + punct_cnt) / n >= 0.88:
        eng_score, eng_clean, _ = score_plaintext_bytes(raw)
        if eng_clean and eng_score >= 2.2:
            return ("clean_alpha", 0.98)
        if 0.06 <= (space_cnt / n) <= 0.30:
            return ("clean_alpha", 0.94)

    # 4. Strict Base64 wrapper (no spaces, legal charset, valid decode, not random punctuation)
    if len(stripped) >= 16 and " " not in stripped and _STRICT_B64_RE.match(stripped):
        if len(stripped) % 4 == 0 or stripped.endswith("="):
            b64_inner = _try_decode_base64(stripped)
            if b64_inner is not None and len(b64_inner) >= 8:
                # Reject pure-lowercase/pure-alpha single words masquerading as Base64
                has_b64_mix = (
                    stripped.endswith("=")
                    or "+" in stripped
                    or "/" in stripped
                    or (any(c.isupper() for c in stripped) and any(c.islower() for c in stripped) and any(c.isdigit() for c in stripped))
                )
                if has_b64_mix:
                    return ("strict_b64", 0.90)

    # 5. Clean structured code / telemetry text (e.g. AUTH_TOKEN=8F4C | NODE=0x44B9)
    code_weird = sum(1 for c in text if not (c.isalnum() or c in _CODE_TEXT_PUNCT))
    if code_weird == 0 and space_cnt >= 2 and alpha_cnt >= 8 and (space_cnt / n) >= 0.04:
        # Must NOT have excessive single-symbol noise (like '%' or '#' replacing every space in low-key XOR)
        sym_cnt = sum(1 for c in text if not (c.isalnum() or c == " "))
        if sym_cnt / n <= 0.25:
            return ("clean_code", 0.85)

    return ("none", 0.0)


def _single_byte_xor_solvability(eff_bytes: bytes) -> Tuple[float, str]:
    """Fast vectorized check (k = 1..255) whether a single-byte XOR key unlocks a valid inner layer.

    Distinguishes:
      - Single-Byte XOR (including stealth low keys 0x01..0x1F) -> returns (0.85..0.99, kind)
      - Nonlinear Q-SPN ECB/CTR raw hex & Repeating-Key XOR     -> returns (0.02, 'none')
    """
    if len(eff_bytes) < 4:
        return (0.02, "none")

    probe = np.frombuffer(eff_bytes[:128], dtype=np.uint8)
    keys = np.arange(1, 256, dtype=np.uint8)[:, None]
    xored = probe[None, :] ^ keys  # shape (255, L)

    # Vectorized printable-ASCII filter
    bad = ((xored < 32) & (xored != 9) & (xored != 10) & (xored != 13)) | (xored >= 127)
    valid_keys = np.flatnonzero(~bad.any(axis=1)) + 1  # key values in 1..255
    if len(valid_keys) == 0:
        return (0.02, "none")

    best_q = 0.02
    best_kind = "none"
    for k_np in valid_keys:
        k = int(k_np)
        cand = bytes(b ^ k for b in eff_bytes)
        kind, q = _classify_decoded_payload_structure(cand)
        if q > best_q:
            best_q = q
            best_kind = kind
            if best_q >= 0.98:
                break
    return (best_q, best_kind)


def is_valid_unencrypted_hex_payload(eff_bytes: bytes) -> bool:
    """Return True ONLY if raw bytes from a hex string are a genuine unencrypted inner payload.

    Prevents stealth low-key XOR (0x01..0x1F) from spoofing a UTF-8 Hex encoding wrapper!
    """
    kind, q = _classify_decoded_payload_structure(eff_bytes)
    if kind == "none":
        return False
    # Extra guard: if k=0 only looks like strict_b64 or clean_code, verify no non-zero XOR key
    # unlocks an even strictly stronger structure (like QSPN1. or pure lowercase hex!)
    if kind in ("strict_b64", "clean_code"):
        xor_q, xor_kind = _single_byte_xor_solvability(eff_bytes)
        if xor_kind in ("qspn_token", "pure_hex") or xor_q > q + 0.06:
            return False
    return True


def extract_crypto_features(text_input: str) -> Tuple[np.ndarray, Dict[str, float]]:
    """Extract 6 normalized cryptographic features in [0, 1] for 6-qubit QNN encoding."""
    raw_in = text_input.strip()
    if not raw_in:
        vec = np.zeros(NUM_QUBITS, dtype=np.float64)
        return vec, {name: 0.0 for name in FEATURE_NAMES}

    is_qspn_token = raw_in.startswith("QSPN1.")
    clean_hex = _clean_hex_string(raw_in) if not is_qspn_token else None
    has_hex_structure = bool(
        clean_hex and (any(c.isdigit() for c in clean_hex) or len(clean_hex) >= 12)
    )

    # Check Base64 wrapper signature (no spaces, valid Base64, not pure hex, not QSPN1)
    is_b64_candidate = False
    b64_decoded: Optional[bytes] = None
    if not is_qspn_token and not has_hex_structure and " " not in raw_in and len(raw_in) >= 12:
        if re.fullmatch(r"[A-Za-z0-9+/=_-]+", raw_in):
            b64_decoded = _try_decode_base64(raw_in)
            if b64_decoded is not None:
                is_b64_candidate = True

    # Determine effective byte sequence for entropy & IC
    if is_qspn_token:
        parts = raw_in.split(".")
        ct_hex_part = parts[5] if len(parts) == 6 else ""
        try:
            eff_bytes = bytes.fromhex(ct_hex_part)
        except Exception:
            eff_bytes = raw_in.encode("utf-8", errors="ignore")
    elif has_hex_structure and clean_hex:
        eff_bytes = bytes.fromhex(clean_hex)
    else:
        eff_bytes = raw_in.encode("utf-8", errors="ignore")

    # Feature 0: Normalized Shannon Entropy (H / 8.0)
    h_bits = _shannon_entropy(eff_bytes)
    f0_entropy = min(1.0, max(0.0, h_bits / 8.0))

    # Feature 1: Index of Coincidence (on decoded bytes for hex/QSPN, on letters for text)
    if is_qspn_token or has_hex_structure:
        ic_val = _byte_ic(eff_bytes)
        f1_ic = min(1.0, max(0.0, ic_val / 0.095))
    else:
        alpha = "".join(ch.lower() for ch in raw_in if ch.isalpha())
        ic_val = _index_of_coincidence(alpha) if len(alpha) >= 4 else _byte_ic(eff_bytes)
        f1_ic = min(1.0, max(0.0, ic_val / 0.085))

    # Feature 2: English Readability (for text) OR Single-Byte Linear XOR Solvability (for hex/block!)
    if is_qspn_token:
        hex_is_ascii_wrapper = False
        f2_readability = 0.02
    elif has_hex_structure:
        hex_is_ascii_wrapper = is_valid_unencrypted_hex_payload(eff_bytes)
        if hex_is_ascii_wrapper:
            f2_readability = 0.05
        else:
            # Qubit 2 acts as Linear vs. Nonlinear Block-Cipher Discriminator!
            # Fires HIGH (~0.85..0.99) for single-byte XOR (even stealth keys 0x01..0x1F!),
            # stays LOW (0.02) for Raw Q-SPN ECB/CTR & Repeating-Key XOR!
            xor_solv, _ = _single_byte_xor_solvability(eff_bytes)
            f2_readability = xor_solv
    else:
        hex_is_ascii_wrapper = False
        raw_score, is_clean, decoded_txt = score_plaintext_bytes(eff_bytes)
        # Penalize unspaced Base64-like tokens in readability
        if is_b64_candidate and (any(c.isdigit() for c in raw_in) or raw_in.endswith("=") or len(raw_in) >= 20):
            raw_score = min(raw_score, -1.0)
        # Smooth sigmoid centered at score 2.6
        f2_readability = 1.0 / (1.0 + math.exp(-(raw_score - 2.6) * 1.35)) if is_clean else 0.02

    # Feature 3: Hex / Block Format Indicator
    if is_qspn_token:
        f3_hex_fmt = 1.0
    elif has_hex_structure:
        f3_hex_fmt = 0.92
    else:
        f3_hex_fmt = 0.0

    # Feature 4: Base64 / Encoding Wrapper Signature
    if is_b64_candidate and b64_decoded is not None:
        b64_score = 0.78
        if raw_in.endswith("=") or "+" in raw_in or "/" in raw_in or any(c.isdigit() for c in raw_in):
            b64_score = 0.96
        if b64_decoded.startswith(b"QSPN1.") or all(
            32 <= b <= 126 or b in (9, 10, 13) for b in b64_decoded[:32]
        ):
            b64_score = 0.98
        f4_encoding = b64_score
    elif hex_is_ascii_wrapper:
        f4_encoding = 0.94
    else:
        f4_encoding = 0.0

    # Feature 5: Polyalphabetic / Multi-Byte Periodicity Signal (extended to p = 2..16!)
    f5_period = 0.0
    if is_qspn_token:
        f5_period = 0.02
    elif has_hex_structure and len(eff_bytes) >= 12:
        # If single-byte XOR already solved it cleanly, suppress spurious multi-byte periodicity!
        if f2_readability >= 0.80:
            f5_period = 0.04
        else:
            global_bic = _byte_ic(eff_bytes)
            max_col_ic = global_bic
            min_ham = 8.0
            upper_p = min(16, max(2, len(eff_bytes) // 4))
            for p in range(2, upper_p + 1):
                col_ics = [_byte_ic(eff_bytes[j::p]) for j in range(p)]
                avg_cic = sum(col_ics) / p
                # Mild confidence weight when columns are short
                conf_w = min(1.0, (len(eff_bytes) / p) / 5.0)
                eff_cic = global_bic + (avg_cic - global_bic) * conf_w
                if eff_cic > max_col_ic:
                    max_col_ic = eff_cic
                h_d = _normalized_hamming(eff_bytes, p)
                if h_d < min_ham:
                    min_ham = h_d
            ic_lift = max(0.0, max_col_ic - global_bic)
            ham_signal = max(0.0, (3.6 - min_ham) / 1.8)
            if global_bic < 0.054:
                f5_period = min(1.0, max(0.0, ic_lift * 15.0 + 0.45 * ham_signal))
            else:
                f5_period = min(0.20, ic_lift * 3.0)
    elif not is_b64_candidate:
        alpha = "".join(ch.lower() for ch in raw_in if ch.isalpha())
        if len(alpha) >= 14:
            global_aic = _index_of_coincidence(alpha)
            max_col_aic = global_aic
            # Extended to period 16 so 11–16 letter Vigenère keywords trigger strong periodicity!
            upper_p = min(16, max(2, len(alpha) // 4))
            for p in range(2, upper_p + 1):
                c_ics = [_index_of_coincidence(alpha[j::p]) for j in range(p)]
                avg_c = sum(c_ics) / p
                conf_w = min(1.0, (len(alpha) / p) / 5.5)
                eff_c = global_aic + (avg_c - global_aic) * conf_w
                if eff_c > max_col_aic:
                    max_col_aic = eff_c
            ic_lift = max(0.0, max_col_aic - global_aic)
            if global_aic < 0.058:
                f5_period = min(1.0, max(0.0, ic_lift * 24.0 + max(0.0, (0.058 - global_aic) * 20.0)))
            else:
                f5_period = min(0.15, ic_lift * 4.5)

    vec = np.array(
        [f0_entropy, f1_ic, f2_readability, f3_hex_fmt, f4_encoding, f5_period],
        dtype=np.float64,
    )
    feat_dict = {name: round(float(val), 4) for name, val in zip(FEATURE_NAMES, vec)}
    return vec, feat_dict


# =============================================================================
# 2. REAL 6-QUBIT QISKIT PARAMETERIZED QUANTUM CIRCUIT (PQC)
# =============================================================================

def unpack_qnn_params(flat_params: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Unpack flat parameter vector into (quantum_angles[L,Q,2], readout_W[C,12], readout_b[C])."""
    n_angles = NUM_LAYERS * NUM_QUBITS * 2  # 36 quantum gate angles
    n_w = NUM_CLASSES * NUM_OBS  # 7 * 12 = 84 readout weights
    angles = flat_params[:n_angles].reshape(NUM_LAYERS, NUM_QUBITS, 2)
    w_out = flat_params[n_angles : n_angles + n_w].reshape(NUM_CLASSES, NUM_OBS)
    b_out = flat_params[n_angles + n_w : n_angles + n_w + NUM_CLASSES]
    return angles, w_out, b_out


def build_qnn_circuit(
    features: np.ndarray,
    quantum_angles: np.ndarray,
    circuit_name: str = "OBSIDIAN_6Q_QNN",
) -> QuantumCircuit:
    """Build the authentic 6-qubit Qiskit Variational Quantum Neural Network circuit."""
    qreg = QuantumRegister(NUM_QUBITS, "qnn")
    qc = QuantumCircuit(qreg, name=circuit_name)

    # Feature Map: RY(pi * x_i) + CZ ring entanglement
    for q in range(NUM_QUBITS):
        qc.ry(float(features[q] * math.pi), qreg[q])
    for q in range(NUM_QUBITS):
        qc.cz(qreg[q], qreg[(q + 1) % NUM_QUBITS])
    qc.barrier()

    # Variational Ansatz Layers (RY + RZ + CNOT ring + data re-uploading)
    for layer in range(NUM_LAYERS):
        for q in range(NUM_QUBITS):
            qc.ry(float(quantum_angles[layer, q, 0]), qreg[q])
            qc.rz(float(quantum_angles[layer, q, 1]), qreg[q])
        for q in range(NUM_QUBITS):
            qc.cx(qreg[q], qreg[(q + 1) % NUM_QUBITS])
        if layer < NUM_LAYERS - 1:
            for q in range(NUM_QUBITS):
                qc.ry(float(features[q] * math.pi * 0.5), qreg[q])
        qc.barrier()

    return qc


def _qiskit_quantum_expectations(features: np.ndarray, quantum_angles: np.ndarray) -> Tuple[np.ndarray, QuantumCircuit]:
    """Execute the genuine Qiskit circuit via Statevector and compute 12 Pauli expectations."""
    qc = build_qnn_circuit(features, quantum_angles)
    sv = Statevector.from_instruction(qc)
    probs = np.abs(sv.data) ** 2  # shape (64,)
    exp_vals = _OBS_EIGS @ probs  # shape (12,)
    return exp_vals, qc


def _fast_batch_quantum_expectations(X: np.ndarray, quantum_angles: np.ndarray) -> np.ndarray:
    """Exact statevector batch simulator (matches Qiskit Statevector to <1e-12) for fast training."""
    batch_n = X.shape[0]
    state = np.zeros((batch_n, 1 << NUM_QUBITS), dtype=np.complex128)
    state[:, 0] = 1.0

    def apply_ry_all(st: np.ndarray, thetas: np.ndarray) -> np.ndarray:
        # thetas shape: (batch_n, NUM_QUBITS) or (NUM_QUBITS,)
        for q in range(NUM_QUBITS):
            th = thetas[:, q] if thetas.ndim == 2 else thetas[q]
            c = np.cos(0.5 * th)
            s = np.sin(0.5 * th)
            if thetas.ndim == 2:
                c = c[:, None]
                s = s[:, None]
            i0 = _QUBIT_ZERO_IDX[q]
            i1 = _QUBIT_ONE_IDX[q]
            a0 = st[:, i0].copy()
            a1 = st[:, i1].copy()
            st[:, i0] = c * a0 - s * a1
            st[:, i1] = s * a0 + c * a1
        return st

    def apply_rz_all(st: np.ndarray, phis: np.ndarray) -> np.ndarray:
        for q in range(NUM_QUBITS):
            ph = phis[q]
            e_neg = np.exp(-0.5j * ph)
            e_pos = np.exp(0.5j * ph)
            st[:, _QUBIT_ZERO_IDX[q]] *= e_neg
            st[:, _QUBIT_ONE_IDX[q]] *= e_pos
        return st

    # Feature Map
    state = apply_ry_all(state, X * math.pi)
    state *= _CZ_RING_SIGN[None, :]

    # Variational Ansatz Layers
    for layer in range(NUM_LAYERS):
        state = apply_ry_all(state, quantum_angles[layer, :, 0])
        state = apply_rz_all(state, quantum_angles[layer, :, 1])
        for q in range(NUM_QUBITS):
            state = state[:, _CNOT_PERMS[q]]
        if layer < NUM_LAYERS - 1:
            state = apply_ry_all(state, X * (math.pi * 0.5))

    probs = (state.real ** 2) + (state.imag ** 2)  # (batch_n, 64)
    return probs @ _OBS_EIGS.T  # (batch_n, 12)


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    ex = np.exp(shifted)
    return ex / np.sum(ex, axis=-1, keepdims=True)


# =============================================================================
# 3. SYNTHETIC MULTI-CIPHER TRAINING DATASET GENERATOR & TRAINER
# =============================================================================

_CORPUS_SENTENCES: List[str] = [
    "Quantum computers apply amplitude amplification across every column to break classical ciphers quickly.",
    "The secret transmission arrived before midnight near the old stone bridge with strict security protocols.",
    "Modern post quantum cryptography relies on structured lattice problems and symmetric key expansion.",
    "Meet at the harbor warehouse tomorrow morning and bring the verified encryption key safely.",
    "Information theoretic secrecy guarantees that an eavesdropper gains zero information without the pad.",
    "Superposition and phase kickback allow quantum circuits to evaluate exponentially many states in parallel.",
    "Always verify the quantum bit error rate before using a distributed key to protect sensitive messages.",
    "History shows that polyalphabetic substitution leaks periodicity through the Friedman index of coincidence.",
    "Digital signatures and authenticated encryption defend network traffic against tampering and forgery.",
    "Careful engineering turns abstract quantum algorithms into fast interactive tools for real experimentation.",
    "Never reuse a one time pad across two different messages because XORing ciphertexts exposes both plaintexts.",
    "Our research team tested reversible Toffoli gates inside Qiskit Aer with exact statevector verification.",
    "The quick brown fox jumps over the lazy dog while testing natural English frequency distributions.",
    "Every layer of nested encryption leaves a distinct statistical fingerprint in entropy and autocorrelation.",
    "Short messages can be ambiguous unless frequency scoring combines unigrams, bigrams, and word structure.",
    "Attack at dawn along the northern ridge once the secure channel confirms zero eavesdropping activity.",
    "Quantum phase estimation extracts modular periods to factor semiprime integers in polynomial gate depth.",
    "Entangled qubits share correlations stronger than any classical hidden variable model can reproduce.",
    "Breaking weak repeating keys demonstrates why modern systems demand cryptographically random nonces.",
    "The watcher sees what others miss when inspecting ciphertext distributions across multiple rounds.",
]

_KEYWORDS = [
    "KEY", "ICE", "SUN", "CODE", "LOCK", "DARK", "CIPHER", "QUANTUM",
    "OBSIDIAN", "SHADOW", "CRYPTO", "SECRET", "QUANTUMLAB", "OBSIDIANCRYPT",
    "CRYPTANALYSIS", "PHOTONMATRIX",
]


def generate_training_dataset(
    samples_per_class: int = 44,
    seed: int = 2026,
) -> Tuple[np.ndarray, np.ndarray]:
    """Generate a balanced 7-class cryptographic dataset with hard nested-layer negatives."""
    rng = random.Random(seed)
    X_list: List[np.ndarray] = []
    y_list: List[int] = []

    def sample_text() -> str:
        if rng.random() < 0.40:
            return rng.choice(_CORPUS_SENTENCES)
        s1 = rng.choice(_CORPUS_SENTENCES)
        s2 = rng.choice(_CORPUS_SENTENCES)
        combined = f"{s1} {s2}"
        max_len = rng.randint(55, min(160, len(combined)))
        return combined[:max_len].strip()

    for _ in range(samples_per_class):
        # Class 0: plaintext
        pt = sample_text()
        X_list.append(extract_crypto_features(pt)[0])
        y_list.append(0)

        # Class 1: caesar
        pt1 = sample_text()
        shift = rng.randint(1, 25)
        X_list.append(extract_crypto_features(caesar_shift_text(pt1, shift))[0])
        y_list.append(1)

        # Class 2: vigenere (including 11–16 letter keywords!)
        pt2 = sample_text()
        kw = rng.choice(_KEYWORDS)
        X_list.append(extract_crypto_features(vigenere_transform(pt2, kw, decrypt=False))[0])
        y_list.append(2)

        # Class 3: xor_single (including stealth low keys 0x01..0x1F + XOR over Caesar/Vig/Hex/QSPN!)
        pt3 = sample_text()
        x_var = rng.random()
        if x_var < 0.25:
            pt3 = caesar_shift_text(pt3, rng.randint(1, 25))
        elif x_var < 0.45:
            pt3 = vigenere_transform(pt3, rng.choice(_KEYWORDS), decrypt=False)
        elif x_var < 0.65:
            pt3 = encrypt_message(pt3[:45], key_bits=6, mode="ctr")["encrypted_token"]
        elif x_var < 0.80:
            pt3 = repeating_xor_encrypt_hex(pt3[:65], rng.choice(_KEYWORDS[:8]))["ciphertext_hex"]
        # Explicitly sample stealth low keys (0x01..0x1F) 35% of the time!
        k_byte = rng.randint(1, 31) if rng.random() < 0.35 else rng.randint(32, 255)
        ct_xor = xor_encrypt_hex(pt3, k_byte)["ciphertext_hex"]
        X_list.append(extract_crypto_features(ct_xor)[0])
        y_list.append(3)

        # Class 4: xor_repeating (over plaintext, Vigenère, AND QSPN1 tokens!)
        pt4 = sample_text()
        if len(pt4) < 75:
            pt4 = f"{pt4} {rng.choice(_CORPUS_SENTENCES)}"
        rx_var = rng.random()
        if rx_var < 0.30:
            pt4 = vigenere_transform(pt4, rng.choice(_KEYWORDS[:10]), decrypt=False)
        elif rx_var < 0.55:
            pt4 = encrypt_message(pt4[:65], key_bits=8, mode="ctr")["encrypted_token"]
        kw4 = rng.choice(_KEYWORDS[:10] + ["#9$k!7@", "X4@p!2"])
        ct_rx = repeating_xor_encrypt_hex(pt4, kw4)["ciphertext_hex"]
        X_list.append(extract_crypto_features(ct_rx)[0])
        y_list.append(4)

        # Class 5: encoding (Base64 of hex/raw-XOR/Vigenère/QSPN OR genuine Hex wrapper)
        pt5 = sample_text()
        enc_variant = rng.random()
        if enc_variant < 0.28:
            inner_hex = xor_encrypt_hex(pt5, rng.randint(1, 255))["ciphertext_hex"]
            wrapped = base64.b64encode(inner_hex.encode("utf-8")).decode("ascii")
        elif enc_variant < 0.50:
            inner = bytes.fromhex(xor_encrypt_hex(pt5, rng.randint(1, 255))["ciphertext_hex"])
            wrapped = base64.b64encode(inner).decode("ascii")
        elif enc_variant < 0.72:
            if rng.random() < 0.5:
                inner_str = vigenere_transform(pt5, rng.choice(_KEYWORDS), decrypt=False)
            else:
                inner_str = encrypt_message(pt5[:45], key_bits=6, mode="ctr")["encrypted_token"]
            wrapped = base64.b64encode(inner_str.encode("utf-8")).decode("ascii")
        elif enc_variant < 0.86:
            # Hex wrapper around inner hex ciphertext (e.g. XOR -> Hex)
            inner_hex = xor_encrypt_hex(pt5[:55], rng.randint(1, 255))["ciphertext_hex"]
            wrapped = inner_hex.encode("utf-8").hex()
        else:
            # Hex wrapper around ASCII text / QSPN1 token
            wrapped = pt5[:60].encode("utf-8").hex()
        X_list.append(extract_crypto_features(wrapped)[0])
        y_list.append(5)

        # Class 6: qspn_block (CTR & ECB, both QSPN1 token & raw Q-SPN hex!)
        pt6 = sample_text()[: rng.randint(30, 75)]
        kb = rng.choice([4, 5, 6, 8, 10, 12])
        mode = rng.choice(["ctr", "ecb"])
        enc6 = encrypt_message(pt6, key_bits=kb, mode=mode)
        sample6 = enc6["encrypted_token"] if rng.random() < 0.50 else enc6["ciphertext_hex"]
        X_list.append(extract_crypto_features(sample6)[0])
        y_list.append(6)

    X = np.vstack(X_list)
    y = np.array(y_list, dtype=np.int64)
    idx = list(range(len(y)))
    rng.shuffle(idx)
    return X[idx], y[idx]


def train_qnn_model(
    samples_per_class: int = 44,
    max_iter: int = 85,
    seed: int = 2026,
    save_to_disk: bool = True,
) -> Dict[str, Any]:
    """Train the 6-qubit Qiskit Variational QNN using SciPy L-BFGS-B on exact statevectors."""
    t_start = time.perf_counter()
    X, y = generate_training_dataset(samples_per_class=samples_per_class, seed=seed)

    # 80/20 train/validation split
    n_total = len(y)
    split = int(n_total * 0.8)
    X_train, y_train = X[:split], y[:split]
    X_val, y_val = X[split:], y[split:]

    rng_np = np.random.default_rng(seed)
    n_angles = NUM_LAYERS * NUM_QUBITS * 2
    n_w = NUM_CLASSES * NUM_OBS
    n_params = n_angles + n_w + NUM_CLASSES
    init_params = rng_np.normal(0.0, 0.45, size=n_params)

    loss_history: List[Dict[str, Any]] = []
    eval_counter = {"step": 0}
    l2_reg = 1e-3

    def loss_and_grad(params: np.ndarray) -> Tuple[float, np.ndarray]:
        """Exact loss + analytical readout gradient + Quantum Parameter-Shift Rule for gate angles."""
        angles, w_out, b_out = unpack_qnn_params(params)
        obs = _fast_batch_quantum_expectations(X_train, angles)  # (N, 12)
        logits = obs @ w_out.T + b_out[None, :]  # (N, 7)
        probs = _softmax(logits)

        n_tr = len(y_train)
        ce = -np.mean(np.log(np.clip(probs[np.arange(n_tr), y_train], 1e-12, 1.0)))
        reg = l2_reg * float(np.sum(w_out ** 2))
        loss = float(ce + reg)

        # Exact analytical gradient wrt logits: dL/dlogits = (probs - one_hot) / N
        dlogits = probs.copy()
        dlogits[np.arange(n_tr), y_train] -= 1.0
        dlogits /= n_tr  # (N, 7)

        grad_w = dlogits.T @ obs + 2.0 * l2_reg * w_out  # (7, 12)
        grad_b = np.sum(dlogits, axis=0)  # (7,)

        # Exact Quantum Parameter-Shift Rule for all 36 RY/RZ gate angles:
        # d<O>/d(theta_j) = 0.5 * (<O>(theta_j + pi/2) - <O>(theta_j - pi/2))
        d_obs = dlogits @ w_out  # (N, 12)
        grad_angles = np.zeros_like(angles)
        half_pi = 0.5 * math.pi
        for l_idx in range(NUM_LAYERS):
            for q_idx in range(NUM_QUBITS):
                for g_idx in range(2):
                    angles[l_idx, q_idx, g_idx] += half_pi
                    obs_plus = _fast_batch_quantum_expectations(X_train, angles)
                    angles[l_idx, q_idx, g_idx] -= math.pi
                    obs_minus = _fast_batch_quantum_expectations(X_train, angles)
                    angles[l_idx, q_idx, g_idx] += half_pi
                    d_exp = 0.5 * (obs_plus - obs_minus)
                    grad_angles[l_idx, q_idx, g_idx] = float(np.sum(d_obs * d_exp))

        grad_flat = np.concatenate([grad_angles.ravel(), grad_w.ravel(), grad_b.ravel()])
        return loss, grad_flat

    def callback(xk: np.ndarray) -> None:
        eval_counter["step"] += 1
        step = eval_counter["step"]
        angles, w_out, b_out = unpack_qnn_params(xk)
        tr_obs = _fast_batch_quantum_expectations(X_train, angles)
        tr_probs = _softmax(tr_obs @ w_out.T + b_out[None, :])
        tr_loss = float(-np.mean(np.log(np.clip(tr_probs[np.arange(len(y_train)), y_train], 1e-12, 1.0))))
        tr_acc = float(np.mean(np.argmax(tr_probs, axis=1) == y_train))

        va_obs = _fast_batch_quantum_expectations(X_val, angles)
        va_probs = _softmax(va_obs @ w_out.T + b_out[None, :])
        va_loss = float(-np.mean(np.log(np.clip(va_probs[np.arange(len(y_val)), y_val], 1e-12, 1.0))))
        va_acc = float(np.mean(np.argmax(va_probs, axis=1) == y_val))

        loss_history.append(
            {
                "epoch": step,
                "train_loss": round(tr_loss, 4),
                "val_loss": round(va_loss, 4),
                "train_acc": round(tr_acc, 4),
                "val_acc": round(va_acc, 4),
            }
        )

    # Record epoch 0 before optimization
    callback(init_params)

    opt = minimize(
        loss_and_grad,
        init_params,
        method="L-BFGS-B",
        jac=True,
        callback=callback,
        options={"maxiter": max_iter, "ftol": 1e-6},
    )

    best_params = opt.x
    angles, w_out, b_out = unpack_qnn_params(best_params)

    # Compute final training & validation metrics + 7x7 confusion matrix
    tr_preds = np.argmax(_softmax(_fast_batch_quantum_expectations(X_train, angles) @ w_out.T + b_out[None, :]), axis=1)
    va_preds = np.argmax(_softmax(_fast_batch_quantum_expectations(X_val, angles) @ w_out.T + b_out[None, :]), axis=1)
    train_acc = float(np.mean(tr_preds == y_train))
    val_acc = float(np.mean(va_preds == y_val))

    # Build 7x7 validation confusion matrix (rows = true, cols = predicted)
    cm = [[0 for _ in range(NUM_CLASSES)] for _ in range(NUM_CLASSES)]
    for t_lbl, p_lbl in zip(y_val, va_preds):
        cm[int(t_lbl)][int(p_lbl)] += 1

    # Verify numerical equivalence with Qiskit Statevector on sample 0
    qk_obs, sample_qc = _qiskit_quantum_expectations(X_val[0], angles)
    np_obs = _fast_batch_quantum_expectations(X_val[:1], angles)[0]
    qiskit_max_diff = float(np.max(np.abs(qk_obs - np_obs)))

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    checkpoint: Dict[str, Any] = {
        "version": "1.0",
        "num_qubits": NUM_QUBITS,
        "num_layers": NUM_LAYERS,
        "num_quantum_params": n_angles,
        "total_params": n_params,
        "classes": QNN_CLASSES,
        "feature_names": FEATURE_NAMES,
        "samples_per_class": samples_per_class,
        "train_samples": len(y_train),
        "val_samples": len(y_val),
        "epochs_completed": len(loss_history) - 1,
        "train_accuracy": round(train_acc, 4),
        "val_accuracy": round(val_acc, 4),
        "final_train_loss": loss_history[-1]["train_loss"],
        "final_val_loss": loss_history[-1]["val_loss"],
        "qiskit_statevector_max_diff": qiskit_max_diff,
        "confusion_matrix": cm,
        "loss_history": loss_history,
        "elapsed_ms": elapsed_ms,
        "flat_params": [round(float(v), 6) for v in best_params],
    }

    if save_to_disk:
        WEIGHTS_PATH.write_text(json.dumps(checkpoint, indent=2), encoding="utf-8")

    # Update in-memory cache
    global _CACHED_MODEL
    _CACHED_MODEL = checkpoint

    # Include serialized trained Qiskit QNN circuit
    circuit_info = serialize_circuit(
        sample_qc,
        name=f"OBSIDIAN 6-Qubit Variational QNN ({NUM_LAYERS} Layers, {n_angles} Learned Rotation Gates)",
        note=(
            f"Angle/CZ Feature Map + {NUM_LAYERS} trainable RY/RZ + CNOT ring layers with data re-uploading. "
            f"Validation accuracy: {val_acc * 100:.1f}% across 7 cipher classes."
        ),
    )

    return {
        **{k: v for k, v in checkpoint.items() if k != "flat_params"},
        "class_labels": QNN_CLASS_LABELS,
        "circuit": circuit_info,
    }


_CACHED_MODEL: Optional[Dict[str, Any]] = None


def get_qnn_model() -> Dict[str, Any]:
    """Load bundled pre-trained QNN weights from disk (or auto-train once if absent)."""
    global _CACHED_MODEL
    if _CACHED_MODEL is not None:
        return _CACHED_MODEL
    if WEIGHTS_PATH.exists():
        _CACHED_MODEL = json.loads(WEIGHTS_PATH.read_text(encoding="utf-8"))
        return _CACHED_MODEL
    train_qnn_model(samples_per_class=36, max_iter=75, seed=2026, save_to_disk=True)
    assert _CACHED_MODEL is not None
    return _CACHED_MODEL


def get_qnn_status() -> Dict[str, Any]:
    """Return current trained QNN metrics, loss curve, confusion matrix, and serialized Qiskit circuit."""
    model = get_qnn_model()
    flat = np.array(model["flat_params"], dtype=np.float64)
    angles, _, _ = unpack_qnn_params(flat)
    demo_features = np.array([0.55, 0.72, 0.15, 0.0, 0.0, 0.75], dtype=np.float64)
    qc = build_qnn_circuit(demo_features, angles, circuit_name="OBSIDIAN_Trained_6Q_QNN")
    circuit_info = serialize_circuit(
        qc,
        name=f"OBSIDIAN Trained 6-Qubit QNN ({NUM_LAYERS} Variational Layers, {model['num_quantum_params']} Learned Angles)",
        note=(
            f"Genuine Qiskit Parameterized Quantum Circuit with learned RY/RZ angles "
            f"(Val Accuracy: {model['val_accuracy'] * 100:.1f}%, Qiskit Statevector Δ={model['qiskit_statevector_max_diff']:.2e})."
        ),
    )
    return {
        **{k: v for k, v in model.items() if k != "flat_params"},
        "class_labels": QNN_CLASS_LABELS,
        "circuit": circuit_info,
    }


def classify_with_qnn(text_input: str, include_circuit: bool = True) -> Dict[str, Any]:
    """Run genuine Qiskit Statevector QNN inference to classify any ciphertext or plaintext."""
    t_start = time.perf_counter()
    model = get_qnn_model()
    flat = np.array(model["flat_params"], dtype=np.float64)
    angles, w_out, b_out = unpack_qnn_params(flat)

    features, feature_dict = extract_crypto_features(text_input)
    obs, qc = _qiskit_quantum_expectations(features, angles)
    logits = w_out @ obs + b_out
    probs = _softmax(logits)

    ranked_idx = np.argsort(probs)[::-1]
    top_idx = int(ranked_idx[0])
    predicted_class = QNN_CLASSES[top_idx]
    confidence = float(probs[top_idx])

    class_probabilities = [
        {
            "class_id": QNN_CLASSES[int(i)],
            "label": QNN_CLASS_LABELS[QNN_CLASSES[int(i)]],
            "probability": round(float(probs[int(i)]), 4),
            "is_top": int(i) == top_idx,
        }
        for i in ranked_idx
    ]

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    out: Dict[str, Any] = {
        "predicted_class": predicted_class,
        "predicted_label": QNN_CLASS_LABELS[predicted_class],
        "confidence": round(confidence, 4),
        "features": feature_dict,
        "quantum_expectations": [round(float(v), 4) for v in obs],
        "class_probabilities": class_probabilities,
        "elapsed_ms": elapsed_ms,
    }
    if include_circuit:
        out["circuit"] = serialize_circuit(
            qc,
            name=f"QNN Inference Circuit → Predicted: {QNN_CLASS_LABELS[predicted_class]} ({confidence * 100:.1f}%)",
            note=(
                f"Encoded 6 ciphertext features via RY/CZ feature map, ran {NUM_LAYERS} trained variational layers, "
                f"and measured 12 Pauli-Z/ZZ quantum observables."
            ),
        )
    return out
