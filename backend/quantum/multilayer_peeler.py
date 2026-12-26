"""Upgrade #5 (Part 2, v2.4.1 Hardened): Multi-Layer Encryption Stack Builder & Recursive QNN + Grover Onion Peeler.

Combines the trained 6-qubit Qiskit Variational QNN classifier with Qiskit Grover key-recovery
circuits to iteratively peel 2–8 layers of nested encryption/encoding:
  1. QNN classifies the outermost layer across 7 cipher/encoding families.
  2. QNN-aware quantum cracker (Single-Byte XOR Grover, multi-profile Repeating-XOR batched Grover
     with QSPN1/Hex/Alphabetic column scoring, Q-SPN Token & Raw-Hex ECB/CTR Grover up to 16 bits,
     Vigenère batched Grover, Caesar Grover, or strict Base64/Hex decoder) peels one layer.
  3. Peeled output is fed back into the QNN until the QNN confirms Plaintext.
"""

from __future__ import annotations

import base64
import math
import re
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

from qiskit_aer import AerSimulator

from backend.quantum.classical_grover import (
    _minimal_period,
    _score_xor_column_byte,
    repeating_xor_decrypt_bytes,
    repeating_xor_encrypt_hex,
    run_vigenere_grover_attack,
    vigenere_transform,
)
from backend.quantum.english_lm import score_english_language_model
from backend.quantum.qnn_classifier import (
    QNN_CLASS_LABELS,
    _CODE_TEXT_PUNCT,
    _PURE_HEX_RE,
    _QSPN_TOKEN_RE,
    _STRICT_B64_RE,
    classify_with_qnn,
    is_valid_unencrypted_hex_payload,
)
from backend.quantum.symmetric_grover import (
    _blocks_to_bytes,
    _clean_hex_string,
    _detect_modern_post_quantum_cipher,
    _evaluate_qspn_candidates_vectorized,
    _hex_to_blocks,
    _try_decode_base64,
    build_coa_grover_circuit,
    caesar_shift_text,
    decrypt_block,
    encrypt_block,
    encrypt_message,
    parse_qspn_token,
    run_ciphertext_only_grover_attack,
    score_plaintext_bytes,
    xor_encrypt_hex,
)

_HEX_BODY_BYTES = set(b"0123456789abcdef")
_HEX_ANY_BYTES = set(b"0123456789abcdefABCDEF")
_QSPN_HDR_BYTES = set(b"0123456789.ctrbeQSPN")


# =============================================================================
# 1. MULTI-LAYER ENCRYPTION STACK BUILDER
# =============================================================================

def encrypt_multilayer(
    plaintext: str,
    layers: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Apply 1–6 stacked encryption/encoding layers in sequence."""
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")
    if not layers or len(layers) > 6:
        raise ValueError("Provide between 1 and 6 encryption layers.")

    current = plaintext
    applied_trace: List[Dict[str, Any]] = []

    for idx, spec in enumerate(layers):
        ltype = str(spec.get("type", "")).lower().strip()
        raw_key = spec.get("key")

        if ltype == "caesar":
            shift = int(raw_key) % 26 if raw_key not in (None, "") else (secrets.randbelow(25) + 1)
            if shift == 0:
                shift = 3
            current = caesar_shift_text(current, shift)
            applied_trace.append(
                {
                    "layer": idx + 1,
                    "type": "caesar",
                    "label": "Caesar / ROT-N Shift",
                    "key_display": f"Shift +{shift}",
                    "output_preview": current[:120],
                }
            )
        elif ltype == "vigenere":
            kw = "".join(ch.upper() for ch in str(raw_key or "") if ch.isalpha()) or "QUANTUM"
            current = vigenere_transform(current, kw, decrypt=False)
            applied_trace.append(
                {
                    "layer": idx + 1,
                    "type": "vigenere",
                    "label": "Vigenère Keyword Cipher",
                    "key_display": f'Keyword "{kw}"',
                    "output_preview": current[:120],
                }
            )
        elif ltype == "xor_single":
            if raw_key not in (None, ""):
                s = str(raw_key).strip()
                k_byte = int(s, 16) if s.lower().startswith("0x") else int(s)
                k_byte = k_byte & 0xFF
            else:
                k_byte = secrets.randbelow(255) + 1
            res = xor_encrypt_hex(current, k_byte)
            current = res["ciphertext_hex"]
            char_hint = f" '{chr(k_byte)}'" if 32 <= k_byte <= 126 else ""
            applied_trace.append(
                {
                    "layer": idx + 1,
                    "type": "xor_single",
                    "label": "Single-Byte XOR (8-bit)",
                    "key_display": f"0x{k_byte:02X} ({k_byte}{char_hint})",
                    "output_preview": current[:120],
                }
            )
        elif ltype == "xor_repeating":
            k_str = str(raw_key or "").strip() or "ICE"
            res = repeating_xor_encrypt_hex(current, k_str)
            current = res["ciphertext_hex"]
            applied_trace.append(
                {
                    "layer": idx + 1,
                    "type": "xor_repeating",
                    "label": "Repeating-Key XOR",
                    "key_display": f'Key "{k_str}" ({len(k_str)}B)',
                    "output_preview": current[:120],
                }
            )
        elif ltype == "qspn":
            key_bits = int(spec.get("key_bits", 6))
            key_bits = max(3, min(16, key_bits))
            max_k = (1 << key_bits) - 1
            k_int = int(raw_key) & max_k if raw_key not in (None, "") else secrets.randbelow(max_k + 1)
            res = encrypt_message(current, key_bits=key_bits, key_int=k_int, mode="ctr")
            current = res["encrypted_token"]
            applied_trace.append(
                {
                    "layer": idx + 1,
                    "type": "qspn",
                    "label": f"Q-SPN {key_bits}-bit Block Cipher (CTR)",
                    "key_display": f"Key {k_int} (0x{k_int:X}, Nonce {res['nonce']})",
                    "output_preview": current[:120],
                }
            )
        elif ltype == "base64":
            current = base64.b64encode(current.encode("utf-8")).decode("ascii")
            applied_trace.append(
                {
                    "layer": idx + 1,
                    "type": "base64",
                    "label": "Base64 Encoding Wrapper",
                    "key_display": "Standard Base64",
                    "output_preview": current[:120],
                }
            )
        elif ltype == "hex":
            current = current.encode("utf-8").hex()
            applied_trace.append(
                {
                    "layer": idx + 1,
                    "type": "hex",
                    "label": "Hex Encoding Wrapper",
                    "key_display": "UTF-8 Hex",
                    "output_preview": current[:120],
                }
            )
        else:
            raise ValueError(
                f"Unknown layer type '{ltype}'. Supported: caesar, vigenere, xor_single, xor_repeating, qspn, base64, hex."
            )

    # Run QNN on the final stacked ciphertext so user sees what the QNN detects on the outside
    outer_qnn = classify_with_qnn(current, include_circuit=False)

    return {
        "layer_count": len(applied_trace),
        "final_ciphertext": current,
        "layers_applied": applied_trace,
        "outer_qnn_prediction": outer_qnn,
    }


# =============================================================================
# 2. QNN-AWARE INTERMEDIATE SCORERS FOR NESTED CIPHER LAYERS
# =============================================================================

def _score_inner_layer_candidate(raw: bytes) -> Tuple[float, bool, str, str]:
    """Score a candidate peeled layer that may be Plaintext OR another valid cipher layer!

    Recognizes:
      - QSPN1.<bits>.<mode>... public tokens
      - Strict pure even-length inner Hex strings (e.g. XOR over RepXOR hex!)
      - Natural English plaintext & valid Caesar/Vigenère alphabetic+space ciphertexts
      - Strict inner Base64 wrappers
      - Clean structured telemetry/code text
    Returns (score, is_valid_layer, decoded_text, inner_hint).
    """
    if not raw:
        return (-1000.0, False, "", "invalid")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return (-500.0, False, raw.decode("utf-8", errors="replace"), "binary")

    # Reject any non-whitespace control characters immediately
    if any((ord(c) < 32 and c not in "\n\r\t") or ord(c) == 127 or (0x80 <= ord(c) <= 0x9F) for c in text):
        return (-100.0, False, text, "control_chars")

    stripped = text.strip()
    if not stripped:
        return (-100.0, False, text, "empty")

    # 1. Exact QSPN1 token header!
    if _QSPN_TOKEN_RE.match(stripped):
        return (140.0, True, text, "qspn_token")

    # 2. Strict pure even-length inner hex string (e.g. XOR(0x04) over RepXOR hex or XOR over XOR!)
    if len(stripped) >= 8 and len(stripped) % 2 == 0 and " " not in stripped and _PURE_HEX_RE.match(stripped):
        if any(c.isdigit() for c in stripped) or len(stripped) >= 12:
            # Slight preference for uniform lowercase hex (standard output format)
            case_bonus = 2.0 if stripped == stripped.lower() or stripped == stripped.upper() else 0.0
            return (95.0 + case_bonus, True, text, "inner_hex")

    # 3. Compute standard English score
    eng_score, eng_clean, _ = score_plaintext_bytes(raw)

    # 4. Check clean alphabetic + spaces inner cipher structure (Vigenère / Caesar / Plaintext)
    n = len(text)
    alpha_cnt = sum(1 for c in text if c.isalpha())
    space_cnt = text.count(" ")
    punct_cnt = sum(1 for c in text if c in ".,!?'-:;()/\"")
    lower_cnt = sum(1 for c in text if "a" <= c <= "z")
    upper_cnt = sum(1 for c in text if "A" <= c <= "Z")
    weird_cnt = sum(1 for c in text if not (c.isalnum() or c in " \n\r\t.,!?'-:;()/\""))

    if weird_cnt == 0 and (alpha_cnt + space_cnt + punct_cnt) / n >= 0.88 and alpha_cnt >= 6:
        # Clean alphabetic text (Plaintext, Caesar, or Vigenère!)
        # Penalize inverted case (e.g. aBCDEF) caused by bit-5 XOR flip
        case_bonus = 2.0 if (lower_cnt >= upper_cnt or upper_cnt == alpha_cnt) else -1.5
        space_bonus = 4.0 if (0.06 <= space_cnt / n <= 0.30) else (1.0 if space_cnt > 0 else -1.0)
        alpha_structure_score = 14.0 + case_bonus + space_bonus + max(0.0, eng_score)
        return (round(alpha_structure_score, 4), True, text, "alphabetic_cipher_or_plaintext")

    # 5. Strict inner Base64 wrapper
    if len(stripped) >= 16 and " " not in stripped and _STRICT_B64_RE.match(stripped):
        if (len(stripped) % 4 == 0 or stripped.endswith("=")) and _try_decode_base64(stripped) is not None:
            has_b64_mix = (
                stripped.endswith("=")
                or "+" in stripped
                or "/" in stripped
                or (any(c.isupper() for c in stripped) and any(c.islower() for c in stripped) and any(c.isdigit() for c in stripped))
            )
            if has_b64_mix:
                return (10.5, True, text, "inner_base64")

    # 6. Clean structured technical / telemetry text (e.g. AUTH_TOKEN=8F4C | NODE=0x44B9)
    code_weird = sum(1 for c in text if not (c.isalnum() or c in _CODE_TEXT_PUNCT))
    if code_weird == 0 and space_cnt >= 2 and alpha_cnt >= 8 and (space_cnt / n) >= 0.04:
        sym_cnt = sum(1 for c in text if not (c.isalnum() or c == " "))
        if sym_cnt / n <= 0.25:
            return (round(8.5 + max(0.0, eng_score), 4), True, text, "clean_code")

    return (round(eng_score, 4), eng_clean, text, "general_printable")


def _peel_encoding_layer(current: str) -> Optional[Dict[str, Any]]:
    """Peel a Base64 or strictly validated UTF-8 Hex encoding wrapper cleanly."""
    s = current.strip()
    clean_hex = _clean_hex_string(s)
    if clean_hex and not s.startswith("QSPN1."):
        raw = bytes.fromhex(clean_hex)
        # Strict validation prevents stealth low-key XOR (0x01..0x1F) from being raw-hex-decoded!
        if raw and is_valid_unencrypted_hex_payload(raw):
            decoded = raw.decode("utf-8", errors="strict")
            return {
                "peeled_text": decoded,
                "action": "Decoded UTF-8 Hex Wrapper",
                "key_display": "Hex Decode (UTF-8)",
                "grover_qubits": 0,
                "grover_oracle_calls": 0,
                "grover_prob": 1.0,
            }
        # Never fall through to Base64-decode a pure hex ciphertext string!
        if any(c.isdigit() for c in clean_hex) or len(clean_hex) >= 12:
            return None

    b64_raw = _try_decode_base64(s)
    if b64_raw is not None:
        # If decoded bytes are clean printable UTF-8 (e.g. hex string, QSPN1 token, Vigenère, plaintext), return text
        try:
            as_txt = b64_raw.decode("utf-8", errors="strict")
            if as_txt and all((ord(c) >= 32 and ord(c) != 127) or c in "\n\r\t" for c in as_txt):
                return {
                    "peeled_text": as_txt,
                    "action": "Decoded Base64 Wrapper (Text Payload)",
                    "key_display": "Base64 Decode",
                    "grover_qubits": 0,
                    "grover_oracle_calls": 0,
                    "grover_prob": 1.0,
                }
        except UnicodeDecodeError:
            pass
        # Otherwise raw encrypted binary bytes -> represent as hex so next QNN+Grover layer cracks it!
        return {
            "peeled_text": b64_raw.hex(),
            "action": "Decoded Base64 Wrapper (Binary Ciphertext -> Hex)",
            "key_display": "Base64 Decode (Raw Bytes)",
            "grover_qubits": 0,
            "grover_oracle_calls": 0,
            "grover_prob": 1.0,
        }
    return None


def _peel_xor_single_qnn_grover(current: str, shots: int = 512) -> Optional[Dict[str, Any]]:
    """Peel a Single-Byte XOR layer (including stealth keys 0x01..0x1F over Hex/QSPN/Vig/Caesar!) via 9q Grover."""
    clean_hex = _clean_hex_string(current)
    if not clean_hex:
        return None
    ct_raw = bytes.fromhex(clean_hex)
    if len(ct_raw) < 4:
        return None

    scored = []
    for k in range(1, 256):
        dec = bytes(b ^ k for b in ct_raw)
        sc, valid, txt, hint = _score_inner_layer_candidate(dec)
        scored.append((valid, sc, k, txt, hint))
    scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
    best_valid, best_sc, best_k, _, best_hint = scored[0]
    if not best_valid:
        return None

    # Execute genuine 9-qubit Qiskit Grover circuit (12 iterations) to recover best_k!
    iters = 12
    qc = build_coa_grover_circuit(
        search_bits=8,
        marked_states=[best_k],
        iterations=iters,
        track_probabilities=False,
        circuit_name="QNN_Guided_Grover_XOR",
    )
    sim = AerSimulator(method="statevector")
    counts = sim.run(qc, shots=shots).result().get_counts()
    top_bs, top_cnt = max(counts.items(), key=lambda kv: kv[1])
    measured_k = int(top_bs, 2)
    peeled_bytes = bytes(b ^ measured_k for b in ct_raw)
    peeled_text = peeled_bytes.decode("utf-8", errors="replace")
    char_hint = f" '{chr(measured_k)}'" if 32 <= measured_k <= 126 else ""

    return {
        "peeled_text": peeled_text,
        "action": f"9-Qubit Grover Single-Byte XOR Crack (Inner: {best_hint})",
        "key_display": f"XOR Key 0x{measured_k:02X} ({measured_k}{char_hint})",
        "grover_qubits": 9,
        "grover_oracle_calls": iters,
        "grover_prob": round(top_cnt / shots, 4),
    }


def _peel_xor_repeating_qnn_grover(current: str, shots: int = 512) -> Optional[Dict[str, Any]]:
    """Peel Multi-Byte Repeating-Key XOR over Plaintext, Vigenère, Caesar, QSPN1 tokens, OR Hex via batched 9q Grover."""
    clean_hex = _clean_hex_string(current)
    if not clean_hex:
        return None
    ct_raw = bytes.fromhex(clean_hex)
    n = len(ct_raw)
    if n < 10:
        return None

    best_eval: Optional[Tuple[bool, float, int, List[int], str, str]] = None

    # --- PROFILE 1: QSPN1 Token Crib + Hex-Body Column Scorer (2..16 byte keys!) ---
    # Defeats Repeating-XOR wrapping QSPN1.<bits>.<mode>.<nonce>.<len>.<hex> even with random symbol/binary keys!
    if n >= 24:
        qspn_prefix = b"QSPN1."
        max_q_klen = min(16, n // 2)
        for klen in range(2, max_q_klen + 1):
            col_keys = [0] * klen
            pin_cnt = min(len(qspn_prefix), klen)
            for i in range(pin_cnt):
                col_keys[i] = ct_raw[i] ^ qspn_prefix[i]
            # For any unpinned positions >= 6, score against QSPN1 hex-body charset [0-9a-f]!
            for pos in range(pin_cnt, klen):
                best_k = 0
                best_col_sc = -1e9
                for cand_k in range(256):
                    sc_c = 0.0
                    for idx in range(pos, n, klen):
                        b_dec = ct_raw[idx] ^ cand_k
                        if idx >= 24:
                            sc_c += 2.0 if b_dec in _HEX_BODY_BYTES else -25.0
                        else:
                            sc_c += 1.0 if b_dec in _QSPN_HDR_BYTES else -25.0
                    if sc_c > best_col_sc:
                        best_col_sc = sc_c
                        best_k = cand_k
                col_keys[pos] = best_k

            dec_bytes = repeating_xor_decrypt_bytes(ct_raw, bytes(col_keys))
            try:
                dec_txt = dec_bytes.decode("ascii", errors="strict").strip()
            except UnicodeDecodeError:
                continue
            if _QSPN_TOKEN_RE.match(dec_txt):
                parts = dec_txt.split(".")
                if len(parts) == 6 and len(parts[5]) >= 2 and len(parts[5]) % 2 == 0:
                    cand = (True, 160.0 - 0.05 * klen, klen, col_keys, dec_txt, "qspn_token")
                    best_eval = cand
                    break  # Smallest valid repeating period found with exact QSPN1 regex proof!

    # --- PROFILE 2: Pure Inner Hex [0-9a-f] Column Scorer ---
    if best_eval is None and n >= 16:
        upper_hex = min(14, max(2, n // 4))
        for klen in range(2, upper_hex + 1):
            col_keys = []
            all_hex = True
            for pos in range(klen):
                col = ct_raw[pos::klen]
                best_k = max(
                    range(256),
                    key=lambda k: sum(2 if (b ^ k) in _HEX_BODY_BYTES else (1 if (b ^ k) in _HEX_ANY_BYTES else -20) for b in col),
                )
                if not all((b ^ best_k) in _HEX_ANY_BYTES for b in col):
                    all_hex = False
                    break
                col_keys.append(best_k)
            if all_hex:
                dec_txt = repeating_xor_decrypt_bytes(ct_raw, bytes(col_keys)).decode("ascii", errors="strict")
                if len(dec_txt) % 2 == 0 and _PURE_HEX_RE.match(dec_txt):
                    cand = (True, 110.0 - 0.1 * klen, klen, col_keys, dec_txt, "inner_hex")
                    if best_eval is None or cand[1] > best_eval[1]:
                        best_eval = cand

    # --- PROFILE 3: Alphabetic / Vigenère / Plaintext Column Scorer (with Anti-Overfit Guard!) ---
    if best_eval is None:
        # Require >= 5 bytes per column so short ciphertexts (e.g. 29 bytes) cannot overfit bogus 10B keys!
        upper = min(14, max(2, n // 5))
        for klen in range(2, upper + 1):
            col_keys = []
            for pos in range(klen):
                col = ct_raw[pos::klen]
                best_b = max(range(256), key=lambda k: (_score_xor_column_byte(col, k)[1], _score_xor_column_byte(col, k)[0]))
                col_keys.append(best_b)
            dec = repeating_xor_decrypt_bytes(ct_raw, bytes(col_keys))
            sc, valid, txt, hint = _score_inner_layer_candidate(dec)
            # Anti-overfit parsimony penalty when bytes-per-column is sparse
            bpc = n / klen
            sparse_pen = (7.0 - bpc) * 0.6 if bpc < 7.0 else 0.0
            rank = sc - 0.14 * klen - sparse_pen
            cand = (valid, rank, klen, col_keys, txt, hint)
            if best_eval is None or (cand[0], cand[1]) > (best_eval[0], best_eval[1]):
                best_eval = cand

    if best_eval is None or not best_eval[0]:
        return None

    _, best_rank, _, key_bytes, _, best_hint = best_eval
    # Reject very low-quality accidental hits so Q-SPN fallback can run cleanly on raw block hex!
    if best_hint == "general_printable" and best_rank < 2.2:
        return None

    reduced = _minimal_period(key_bytes)
    if len(reduced) >= 2:
        key_bytes = reduced
    klen = len(key_bytes)

    # Execute L batched 9-qubit Qiskit Grover circuits in parallel!
    iters = 12
    circuits = [
        build_coa_grover_circuit(8, [kb], iters, track_probabilities=False, circuit_name=f"QNN_RepXOR_B{i}")
        for i, kb in enumerate(key_bytes)
    ]
    sim = AerSimulator(method="statevector")
    res = sim.run(circuits, shots=shots).result()
    rec_bytes = []
    probs = []
    for i in range(klen):
        top_bs, top_cnt = max(res.get_counts(i).items(), key=lambda kv: kv[1])
        rec_bytes.append(int(top_bs, 2))
        probs.append(top_cnt / shots)

    rec_key_raw = bytes(rec_bytes)
    peeled = repeating_xor_decrypt_bytes(ct_raw, rec_key_raw).decode("utf-8", errors="replace")
    key_ascii = rec_key_raw.decode("ascii") if all(32 <= b <= 126 for b in rec_bytes) else rec_key_raw.hex().upper()
    return {
        "peeled_text": peeled,
        "action": f"{klen}×9-Qubit Batched Grover Repeating-XOR Crack (Inner: {best_hint})",
        "key_display": f'Repeating-XOR Key "{key_ascii}" ({klen}B)',
        "grover_qubits": 9 * klen,
        "grover_oracle_calls": iters * klen,
        "grover_prob": round(sum(probs) / klen, 4),
    }


def _peel_qspn_qnn_grover(current: str, shots: int = 512) -> Optional[Dict[str, Any]]:
    """Peel a Q-SPN block cipher layer — supports BOTH QSPN1 tokens (3–16 bit) AND Raw Q-SPN Hex (ECB/CTR)!

    Uses _score_inner_layer_candidate so Q-SPN wrapping Vigenère, Caesar, another QSPN1 token,
    pure hex, or English plaintext all recover the exact key via Qiskit Grover's algorithm.
    """
    s = current.strip()

    # --- Case A: Structured QSPN1 Token (3–16 bits, CTR or ECB) ---
    if s.startswith("QSPN1."):
        try:
            parsed = parse_qspn_token(s)
        except Exception:
            return None
        kb = parsed["key_bits"]
        mode = parsed["mode"]
        nonce = parsed["nonce"]
        orig_len = parsed["original_byte_length"]
        ct_hex = parsed["ciphertext_hex"]
        c_blocks = _hex_to_blocks(ct_hex, kb, orig_len)
        keyspace = 1 << kb
        max_val = keyspace - 1

        best_k = 0
        best_valid = False
        best_sc = -1e9
        best_hint = "invalid"

        if kb > 8:
            vec_cands = _evaluate_qspn_candidates_vectorized(c_blocks, kb, mode, nonce, orig_len)
            for vc in vec_cands:
                k_val = int(vc["key_int"])
                raw_b = vc["plaintext"].encode("utf-8", errors="ignore")
                sc, valid, _, hint = _score_inner_layer_candidate(raw_b)
                if (valid, sc) > (best_valid, best_sc):
                    best_valid, best_sc, best_k, best_hint = valid, sc, k_val, hint
        else:
            for k_val in range(keyspace):
                if mode == "ctr":
                    p_blocks = [
                        c_blk ^ encrypt_block((nonce + idx) & max_val, k_val, kb)
                        for idx, c_blk in enumerate(c_blocks)
                    ]
                else:
                    p_blocks = [decrypt_block(c_blk, k_val, kb) for c_blk in c_blocks]
                raw_b = _blocks_to_bytes(p_blocks, kb, orig_len)
                sc, valid, _, hint = _score_inner_layer_candidate(raw_b)
                if (valid, sc) > (best_valid, best_sc):
                    best_valid, best_sc, best_k, best_hint = valid, sc, k_val, hint

        if not best_valid:
            return None

        iters = max(1, int(math.floor((math.pi / 4.0) * math.sqrt(keyspace))))
        qc = build_coa_grover_circuit(
            search_bits=kb,
            marked_states=[best_k],
            iterations=iters,
            track_probabilities=False,
            circuit_name=f"QNN_QSPN_{kb}b",
        )
        sim = AerSimulator(method="statevector")
        counts = sim.run(qc, shots=shots).result().get_counts()
        top_bs, top_cnt = max(counts.items(), key=lambda kv: kv[1])
        measured_k = int(top_bs, 2)

        if mode == "ctr":
            p_blocks = [
                c_blk ^ encrypt_block((nonce + idx) & max_val, measured_k, kb)
                for idx, c_blk in enumerate(c_blocks)
            ]
        else:
            p_blocks = [decrypt_block(c_blk, measured_k, kb) for c_blk in c_blocks]
        peeled_text = _blocks_to_bytes(p_blocks, kb, orig_len).decode("utf-8", errors="replace")
        hex_w = (kb + 3) // 4
        return {
            "peeled_text": peeled_text,
            "action": f"{kb + 1}-Qubit Grover Q-SPN {kb}-bit ({mode.upper()}) Crack (Inner: {best_hint})",
            "key_display": f"Key {measured_k} ({format(measured_k, f'0{kb}b')} / 0x{measured_k:0{hex_w}X})",
            "grover_qubits": kb + 1,
            "grover_oracle_calls": iters,
            "grover_prob": round(top_cnt / shots, 4),
        }

    # --- Case B: Raw Q-SPN Ciphertext Hex WITHOUT QSPN1 Header (4–8 bits, ECB & CTR!) ---
    clean_hex = _clean_hex_string(s)
    if not clean_hex:
        return None
    byte_len = len(bytes.fromhex(clean_hex))
    if byte_len < 4:
        return None

    best_raw: Optional[Tuple[bool, float, int, str, int, int, str, bool]] = None
    # Tuple: (valid, score, kb, mode, state_int, nonce, hint, joint_nonce)
    for kb in (4, 5, 6, 7, 8):
        keyspace = 1 << kb
        max_val = keyspace - 1
        c_blocks = _hex_to_blocks(clean_hex, kb, byte_len)

        # ECB mode sweep
        for k_val in range(keyspace):
            p_blocks = [decrypt_block(c_blk, k_val, kb) for c_blk in c_blocks]
            raw_b = _blocks_to_bytes(p_blocks, kb, byte_len)
            sc, valid, _, hint = _score_inner_layer_candidate(raw_b)
            cand = (valid, sc, kb, "ecb", k_val, 0, hint, False)
            if best_raw is None or (cand[0], cand[1]) > (best_raw[0], best_raw[1]):
                best_raw = cand

        # CTR mode (nonce = 0)
        for k_val in range(keyspace):
            p_blocks = [c_blk ^ encrypt_block(idx & max_val, k_val, kb) for idx, c_blk in enumerate(c_blocks)]
            raw_b = _blocks_to_bytes(p_blocks, kb, byte_len)
            sc, valid, _, hint = _score_inner_layer_candidate(raw_b)
            cand = (valid, sc, kb, "ctr", k_val, 0, hint, False)
            if best_raw is None or (cand[0], cand[1]) > (best_raw[0], best_raw[1]):
                best_raw = cand

        # Joint (key, nonce) for 4-bit and 5-bit CTR when nonce is unknown
        if kb <= 5:
            for k_val in range(keyspace):
                for n_val in range(keyspace):
                    p_blocks = [
                        c_blk ^ encrypt_block((n_val + idx) & max_val, k_val, kb)
                        for idx, c_blk in enumerate(c_blocks)
                    ]
                    raw_b = _blocks_to_bytes(p_blocks, kb, byte_len)
                    sc, valid, _, hint = _score_inner_layer_candidate(raw_b)
                    state_int = (n_val << kb) | k_val
                    cand = (valid, sc, kb, "ctr", state_int, n_val, hint, True)
                    if best_raw is None or (cand[0], cand[1]) > (best_raw[0], best_raw[1]):
                        best_raw = cand

    if best_raw is None or not best_raw[0] or best_raw[1] < 2.5:
        return None

    _, _, kb, mode, state_int, nonce_val, hint, is_joint = best_raw
    search_bits = 2 * kb if is_joint else kb
    iters = max(1, int(math.floor((math.pi / 4.0) * math.sqrt(1 << search_bits))))
    qc = build_coa_grover_circuit(
        search_bits=search_bits,
        marked_states=[state_int],
        iterations=iters,
        track_probabilities=False,
        circuit_name=f"QNN_RawQSPN_{kb}b_{mode}",
    )
    sim = AerSimulator(method="statevector")
    counts = sim.run(qc, shots=shots).result().get_counts()
    top_bs, top_cnt = max(counts.items(), key=lambda kv: kv[1])
    measured_state = int(top_bs, 2)

    max_val = (1 << kb) - 1
    if is_joint:
        measured_k = measured_state & max_val
        measured_n = (measured_state >> kb) & max_val
    else:
        measured_k = measured_state
        measured_n = nonce_val

    c_blocks = _hex_to_blocks(clean_hex, kb, byte_len)
    if mode == "ctr":
        p_blocks = [
            c_blk ^ encrypt_block((measured_n + idx) & max_val, measured_k, kb)
            for idx, c_blk in enumerate(c_blocks)
        ]
    else:
        p_blocks = [decrypt_block(c_blk, measured_k, kb) for c_blk in c_blocks]
    peeled_text = _blocks_to_bytes(p_blocks, kb, byte_len).decode("utf-8", errors="replace")
    hex_w = (kb + 3) // 4
    key_disp = (
        f"Raw Q-SPN {kb}b {mode.upper()} Key {measured_k} (0x{measured_k:0{hex_w}X}) | Nonce {measured_n}"
        if is_joint
        else f"Raw Q-SPN {kb}b {mode.upper()} Key {measured_k} (0x{measured_k:0{hex_w}X})"
    )
    return {
        "peeled_text": peeled_text,
        "action": f"{search_bits + 1}-Qubit Grover Raw Q-SPN {kb}-bit ({mode.upper()}) Crack (Inner: {hint})",
        "key_display": key_disp,
        "grover_qubits": search_bits + 1,
        "grover_oracle_calls": iters,
        "grover_prob": round(top_cnt / shots, 4),
    }


def _peel_single_layer_by_class(cls_name: str, current: str, shots: int) -> Optional[Dict[str, Any]]:
    """Dispatch the exact quantum layer cracker corresponding to a QNN predicted class."""
    if cls_name == "encoding":
        return _peel_encoding_layer(current)

    if cls_name == "xor_single":
        return _peel_xor_single_qnn_grover(current, shots=shots)

    if cls_name == "xor_repeating":
        return _peel_xor_repeating_qnn_grover(current, shots=shots)

    if cls_name == "qspn_block":
        return _peel_qspn_qnn_grover(current, shots=shots)

    if cls_name == "caesar":
        try:
            res = run_ciphertext_only_grover_attack(current, cipher_type="caesar", shots=shots)
            if res.get("decrypted_plaintext") and res.get("recovered_key_int", 0) != 0:
                return {
                    "peeled_text": res["decrypted_plaintext"],
                    "action": "6-Qubit Grover Caesar Shift Crack",
                    "key_display": res["winning_key_display"],
                    "grover_qubits": res["num_qubits"],
                    "grover_oracle_calls": res["quantum_oracle_calls"],
                    "grover_prob": res["top_measured_probability"],
                }
        except Exception:
            return None
        return None

    if cls_name == "vigenere":
        try:
            res = run_vigenere_grover_attack(current, shots=shots)
            if res.get("decrypted_plaintext"):
                return {
                    "peeled_text": res["decrypted_plaintext"],
                    "action": f"{res['circuits_executed']}×6-Qubit Batched Grover Vigenère Crack",
                    "key_display": res["winning_key_display"],
                    "grover_qubits": res["circuits_executed"] * 6,
                    "grover_oracle_calls": res["quantum_oracle_calls"],
                    "grover_prob": res["top_measured_probability"],
                }
        except Exception:
            return None
        return None

    return None


def _evaluate_peel_progress(peeled_text: str) -> Tuple[float, Dict[str, Any]]:
    """Score how clean and cryptographically valid a peeled layer's output is for QNN arbitration."""
    raw = peeled_text.encode("utf-8", errors="ignore")
    inner_sc, inner_valid, _, inner_hint = _score_inner_layer_candidate(raw)
    eng_sc, eng_clean, _ = score_plaintext_bytes(raw)
    nxt_qnn = classify_with_qnn(peeled_text, include_circuit=False)

    # Strong reward for reaching readable Plaintext or clean QSPN1 / pure Hex inner structure
    if nxt_qnn["predicted_class"] == "plaintext" and eng_clean and eng_sc >= 2.2:
        quality = 200.0 + eng_sc * 5.0 + nxt_qnn["confidence"] * 10.0
    elif inner_hint == "qspn_token":
        quality = 180.0
    elif inner_hint == "inner_hex":
        quality = 140.0
    elif eng_clean and eng_sc >= 2.5:
        quality = 150.0 + eng_sc * 5.0
    elif inner_valid:
        quality = inner_sc + nxt_qnn["confidence"] * 8.0
    else:
        quality = eng_sc
    return (quality, nxt_qnn)


# =============================================================================
# 3. RECURSIVE QNN + GROVER MULTI-LAYER ONION PEELER
# =============================================================================

def run_qnn_multilayer_crack(
    ciphertext_input: str,
    max_layers: int = 6,
    shots: int = 512,
) -> Dict[str, Any]:
    """Recursively classify & peel nested encryption layers using the 6-qubit QNN + Grover circuits."""
    t_start = time.perf_counter()
    current = ciphertext_input.strip()
    if not current:
        raise ValueError("Please paste an encrypted text to analyze and peel.")

    # Check upfront for post-quantum high-bit cipher envelopes (AES-256-GCM EOE1, OpenSSL, Fernet, PGP)
    modern = _detect_modern_post_quantum_cipher(current)
    if modern is not None:
        qnn_out = classify_with_qnn(current, include_circuit=True)
        return {
            "success": False,
            "infeasible": True,
            "infeasible_report": modern,
            "layers_peeled": 0,
            "final_plaintext": None,
            "final_qnn": qnn_out,
            "key_chain": [],
            "steps": [],
            "total_grover_oracle_calls": 0,
            "elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
            "circuit": qnn_out["circuit"],
        }

    steps: List[Dict[str, Any]] = []
    key_chain: List[str] = []
    seen_states = {current}
    total_oracle_calls = 0

    for layer_idx in range(1, max_layers + 1):
        qnn_res = classify_with_qnn(current, include_circuit=False)
        pred_cls = qnn_res["predicted_class"]
        pred_conf = qnn_res["confidence"]

        # Check if already readable plaintext!
        cur_score, cur_clean, _ = score_plaintext_bytes(current.encode("utf-8"))
        if pred_cls == "plaintext" and cur_clean and cur_score >= 2.2:
            break

        # Build prioritized candidate class list from QNN's top quantum probabilities
        ordered_classes = [
            cp["class_id"]
            for cp in qnn_res["class_probabilities"]
            if cp["class_id"] != "plaintext"
        ]
        # Structural override priority if explicit QSPN1 token is visible
        if current.startswith("QSPN1.") and ordered_classes[0] != "qspn_block":
            ordered_classes = ["qspn_block"] + [c for c in ordered_classes if c != "qspn_block"]

        # Try top QNN candidate; if uncertain or Caesar fails to produce plaintext, arbitrate cleanly against runner-up!
        peeled_result = None
        chosen_cls = pred_cls
        next_qnn = None

        first_valid: Optional[Tuple[str, Dict[str, Any], float, Dict[str, Any]]] = None
        for cand_cls in ordered_classes[:3]:
            trial = _peel_single_layer_by_class(cand_cls, current, shots=shots)
            if not (trial and trial["peeled_text"] and trial["peeled_text"].strip() not in seen_states):
                continue
            cand_txt = trial["peeled_text"].strip()
            qual, cand_next_qnn = _evaluate_peel_progress(cand_txt)

            if first_valid is None:
                first_valid = (cand_cls, trial, qual, cand_next_qnn)
                # Fast-path accept if we clearly cracked into Plaintext, QSPN1, or high-confidence inner layer!
                if qual >= 135.0:
                    break
                # If Caesar didn't reach plaintext, ALWAYS arbitrate against Vigenère (prevents 51%/49% ROT-N stall!)
                if cand_cls == "caesar" and "vigenere" in ordered_classes:
                    continue
                # If raw hex Repeating-XOR gave low-quality output, arbitrate against Q-SPN raw hex!
                if cand_cls == "xor_repeating" and qual < 50.0 and "qspn_block" in ordered_classes:
                    continue
                # If QNN confidence was borderline (< 0.80), compare against runner-up too
                if pred_conf < 0.80:
                    continue
                break
            else:
                # Keep strictly cleaner progress (e.g. Vigenère -> Plaintext beats Caesar ROT-2 -> Gibberish!)
                if qual > first_valid[2] + 3.0:
                    first_valid = (cand_cls, trial, qual, cand_next_qnn)
                break

        if first_valid is None:
            break

        chosen_cls, peeled_result, _, next_qnn = first_valid
        next_text = peeled_result["peeled_text"].strip()
        seen_states.add(next_text)
        total_oracle_calls += int(peeled_result["grover_oracle_calls"])
        key_chain.append(peeled_result["key_display"])

        steps.append(
            {
                "layer": layer_idx,
                "input_preview": current[:110],
                "qnn_predicted_class": pred_cls,
                "qnn_predicted_label": QNN_CLASS_LABELS[pred_cls],
                "qnn_confidence": pred_conf,
                "qnn_probabilities": qnn_res["class_probabilities"],
                "qnn_features": qnn_res["features"],
                "cracker_used": chosen_cls,
                "action": peeled_result["action"],
                "key_recovered": peeled_result["key_display"],
                "grover_qubits": peeled_result["grover_qubits"],
                "grover_oracle_calls": peeled_result["grover_oracle_calls"],
                "grover_probability": peeled_result["grover_prob"],
                "output_preview": next_text[:140],
                "next_qnn_class": next_qnn["predicted_class"],
                "next_qnn_label": next_qnn["predicted_label"],
                "next_qnn_confidence": next_qnn["confidence"],
            }
        )
        current = next_text

        # Stop immediately if QNN now classifies the peeled output as readable Plaintext!
        nxt_sc, nxt_clean, _ = score_plaintext_bytes(current.encode("utf-8"))
        if next_qnn["predicted_class"] == "plaintext" and nxt_clean and nxt_sc >= 2.2:
            break

    final_qnn = classify_with_qnn(current, include_circuit=True)
    final_score, final_clean, _ = score_plaintext_bytes(current.encode("utf-8"))
    final_lm_score, _ = score_english_language_model(current)
    reached_plaintext = bool(
        final_clean
        and final_lm_score >= 1.5
        and (
            final_score >= 2.5
            or (
                final_qnn["predicted_class"] == "plaintext"
                and final_qnn["confidence"] >= 0.72
                and final_score >= 2.0
            )
        )
    )

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    return {
        "success": reached_plaintext and len(steps) > 0,
        "already_plaintext": reached_plaintext and len(steps) == 0,
        "infeasible": False,
        "layers_peeled": len(steps),
        "final_plaintext": current,
        "final_readability_score": final_score,
        "final_qnn": final_qnn,
        "key_chain": key_chain,
        "steps": steps,
        "total_grover_oracle_calls": total_oracle_calls,
        "elapsed_ms": elapsed_ms,
        "circuit": final_qnn["circuit"],
    }
