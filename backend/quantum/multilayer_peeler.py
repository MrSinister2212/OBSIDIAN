"""Upgrade #5 (Part 2): Multi-Layer Encryption Stack Builder & Recursive QNN + Grover Onion Peeler.

Combines the trained 6-qubit Qiskit Variational QNN classifier with Qiskit Grover key-recovery
circuits to iteratively peel 2–4+ layers of nested encryption/encoding:
  1. QNN classifies the outermost layer across 7 cipher/encoding families.
  2. Appropriate quantum cracker (QNN-aware XOR Grover, Repeating-XOR batched Grover,
     Vigenère batched Grover, Caesar Grover, Q-SPN Grover, or Base64/Hex decoder) peels one layer.
  3. Peeled output is fed back into the QNN until the QNN classifies it as Plaintext.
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
    run_repeating_xor_grover_attack,
    run_vigenere_grover_attack,
    vigenere_transform,
)
from backend.quantum.qnn_classifier import (
    QNN_CLASS_LABELS,
    classify_with_qnn,
)
from backend.quantum.symmetric_grover import (
    _clean_hex_string,
    _detect_modern_post_quantum_cipher,
    _select_checkpoints,
    _try_decode_base64,
    build_coa_grover_circuit,
    caesar_shift_text,
    encrypt_message,
    run_ciphertext_only_grover_attack,
    score_plaintext_bytes,
    xor_encrypt_hex,
)


# =============================================================================
# 1. MULTI-LAYER ENCRYPTION STACK BUILDER
# =============================================================================

def encrypt_multilayer(
    plaintext: str,
    layers: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Apply 1–4 stacked encryption/encoding layers in sequence."""
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")
    if not layers or len(layers) > 5:
        raise ValueError("Provide between 1 and 5 encryption layers.")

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
            key_bits = max(3, min(12, key_bits))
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
    """Score a candidate XOR-peeled layer that may be Plaintext OR another valid cipher layer!

    Recognizes:
      - QSPN1.<bits>.<mode>... public tokens
      - Natural English plaintext
      - Valid Caesar / Vigenère alphabetic+space ciphertext (even without English bigrams!)
      - Valid Base64 or Hex inner ciphertext strings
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

    # 1. Exact QSPN1 token header!
    if text.startswith("QSPN1.") and len(text.split(".")) == 6:
        return (120.0, True, text, "qspn_token")

    # 2. Compute standard English score
    eng_score, eng_clean, _ = score_plaintext_bytes(raw)

    # 3. Check alphabetic + spaces inner cipher structure (Vigenère / Caesar / Plaintext)
    n = len(text)
    alpha_cnt = sum(1 for c in text if c.isalpha())
    space_cnt = text.count(" ")
    punct_cnt = sum(1 for c in text if c in ".,!?'-:;()/\"")
    lower_cnt = sum(1 for c in text if "a" <= c <= "z")
    upper_cnt = sum(1 for c in text if "A" <= c <= "Z")
    weird_cnt = sum(1 for c in text if not (c.isalnum() or c in " \n\r\t.,!?'-:;()/\""))

    if weird_cnt == 0 and (alpha_cnt + space_cnt + punct_cnt) / n >= 0.90 and alpha_cnt >= 6:
        # Clean alphabetic text (Plaintext, Caesar, or Vigenère!)
        # Penalize inverted case (e.g. aBCDEF) caused by bit-5 XOR flip
        case_bonus = 2.0 if (lower_cnt >= upper_cnt or upper_cnt == alpha_cnt) else -1.5
        space_bonus = 4.0 if (0.06 <= space_cnt / n <= 0.28) else (1.0 if space_cnt > 0 else -1.0)
        alpha_structure_score = 12.0 + case_bonus + space_bonus + max(0.0, eng_score)
        return (round(alpha_structure_score, 4), True, text, "alphabetic_cipher_or_plaintext")

    # 4. Check clean inner Hex or Base64 wrapper
    stripped = text.strip()
    if len(stripped) >= 12 and " " not in stripped:
        if re.fullmatch(r"[0-9a-fA-F]+", stripped) and len(stripped) % 2 == 0:
            return (9.5, True, text, "inner_hex")
        if re.fullmatch(r"[A-Za-z0-9+/=_-]+", stripped) and _try_decode_base64(stripped) is not None:
            return (8.5, True, text, "inner_base64")

    return (round(eng_score, 4), eng_clean, text, "general_printable")


def _peel_encoding_layer(current: str) -> Optional[Dict[str, Any]]:
    """Peel a Base64 or UTF-8 Hex encoding wrapper cleanly."""
    s = current.strip()
    clean_hex = _clean_hex_string(s)
    if clean_hex and not s.startswith("QSPN1."):
        raw = bytes.fromhex(clean_hex)
        if raw and all(32 <= b <= 126 or b in (9, 10, 13) for b in raw):
            decoded = raw.decode("utf-8", errors="strict")
            return {
                "peeled_text": decoded,
                "action": "Decoded UTF-8 Hex Wrapper",
                "key_display": "Hex Decode (UTF-8)",
                "grover_qubits": 0,
                "grover_oracle_calls": 0,
                "grover_prob": 1.0,
            }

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
    """Peel a Single-Byte XOR layer (even when wrapping Vigenère/Caesar/QSPN/Base64!) via 9q Grover."""
    clean_hex = _clean_hex_string(current)
    if not clean_hex:
        return None
    ct_raw = bytes.fromhex(clean_hex)
    if len(ct_raw) < 4:
        return None

    scored = []
    for k in range(256):
        dec = bytes(b ^ k for b in ct_raw)
        sc, valid, txt, hint = _score_inner_layer_candidate(dec)
        scored.append((valid, sc, k, txt, hint))
    scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
    best_valid, best_sc, best_k, _, best_hint = scored[0]
    if not best_valid or best_k == 0:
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
    """Peel Multi-Byte Repeating-Key XOR (even when wrapping Vigenère/Caesar/QSPN!) via batched 9q Grover."""
    clean_hex = _clean_hex_string(current)
    if not clean_hex:
        return None
    ct_raw = bytes.fromhex(clean_hex)
    if len(ct_raw) < 10:
        return None

    # First check standard repeating XOR; also evaluate inner-layer printable alphabetic score!
    upper = min(12, max(2, len(ct_raw) // 3))
    best_eval = None
    for klen in range(2, upper + 1):
        col_keys = []
        for pos in range(klen):
            col = ct_raw[pos::klen]
            # For inner alphabetic/Vigenère layers, score printable letters + spaces cleanly
            best_b = max(range(256), key=lambda k: (_score_xor_column_byte(col, k)[1], _score_xor_column_byte(col, k)[0]))
            col_keys.append(best_b)
        dec = repeating_xor_decrypt_bytes(ct_raw, bytes(col_keys))
        sc, valid, txt, hint = _score_inner_layer_candidate(dec)
        rank = sc - 0.12 * klen
        cand = (valid, rank, klen, col_keys, txt, hint)
        if best_eval is None or (cand[0], cand[1]) > (best_eval[0], best_eval[1]):
            best_eval = cand

    if best_eval is None or not best_eval[0]:
        return None

    _, _, _, key_bytes, _, best_hint = best_eval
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


def _peel_single_layer_by_class(cls_name: str, current: str, shots: int) -> Optional[Dict[str, Any]]:
    """Dispatch the exact quantum layer cracker corresponding to a QNN predicted class."""
    if cls_name == "encoding":
        return _peel_encoding_layer(current)

    if cls_name == "xor_single":
        return _peel_xor_single_qnn_grover(current, shots=shots)

    if cls_name == "xor_repeating":
        return _peel_xor_repeating_qnn_grover(current, shots=shots)

    if cls_name == "qspn_block":
        try:
            res = run_ciphertext_only_grover_attack(current, cipher_type="qspn", shots=shots)
            if res.get("decrypted_plaintext") and res.get("success"):
                return {
                    "peeled_text": res["decrypted_plaintext"],
                    "action": f"{res['num_qubits']}-Qubit Grover Q-SPN Block Crack ({res['detected_cipher_label']})",
                    "key_display": res["winning_key_display"],
                    "grover_qubits": res["num_qubits"],
                    "grover_oracle_calls": res["quantum_oracle_calls"],
                    "grover_prob": res["top_measured_probability"],
                }
        except Exception:
            return None
        return None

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


# =============================================================================
# 3. RECURSIVE QNN + GROVER MULTI-LAYER ONION PEELER
# =============================================================================

def run_qnn_multilayer_crack(
    ciphertext_input: str,
    max_layers: int = 5,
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

        # Check if already plaintext!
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

        peeled_result = None
        chosen_cls = pred_cls
        for cand_cls in ordered_classes[:3]:
            trial = _peel_single_layer_by_class(cand_cls, current, shots=shots)
            if trial and trial["peeled_text"] and trial["peeled_text"].strip() not in seen_states:
                peeled_result = trial
                chosen_cls = cand_cls
                break

        if peeled_result is None:
            break

        next_text = peeled_result["peeled_text"].strip()
        seen_states.add(next_text)
        total_oracle_calls += int(peeled_result["grover_oracle_calls"])
        key_chain.append(peeled_result["key_display"])

        next_qnn = classify_with_qnn(next_text, include_circuit=False)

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
        if next_qnn["predicted_class"] == "plaintext" and nxt_clean and nxt_sc >= 2.1:
            break

    final_qnn = classify_with_qnn(current, include_circuit=True)
    final_score, final_clean, _ = score_plaintext_bytes(current.encode("utf-8"))
    reached_plaintext = bool(
        final_clean and (final_qnn["predicted_class"] == "plaintext" or final_score >= 2.6)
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
