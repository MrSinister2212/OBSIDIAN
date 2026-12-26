"""Module 2: BB84 Quantum Key Distribution (with Eve Intercept-Resend) & OTP Encryption.

Simulates every individual photon transmission through Qiskit AerSimulator:
1. Alice encodes random bits into Z-basis (|0>, |1>) or X-basis (|+>, |->) qubits.
2. Optional Eve intercepts photons at a configurable rate, measures in a random basis
   (causing quantum state collapse), and re-prepares/resends the collapsed state.
3. Bob measures each arriving photon in a random Z or X basis.
4. Alice & Bob publicly compare bases (sifting), sacrifice a sample to estimate QBER,
   detect eavesdropping (QBER > threshold), and derive a shared secret key for encryption.
"""

from __future__ import annotations

import hashlib
import random
import time
from typing import Any, Dict, List, Optional

from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister
from qiskit_aer import AerSimulator

from backend.quantum.circuit_utils import serialize_circuit


def _build_alice_circuit(bit: int, basis: str) -> QuantumCircuit:
    qc = QuantumCircuit(1, 1)
    if bit == 1:
        qc.x(0)
    if basis == "X":
        qc.h(0)
    return qc


def _build_showcase_bb84_circuit(
    alice_bits: List[int],
    alice_bases: List[str],
    bob_bases: List[str],
    eve_intercepted: List[bool],
    eve_bases: List[Optional[str]],
    eve_bits: List[Optional[int]],
    max_qubits: int = 8,
) -> QuantumCircuit:
    """Build a multi-qubit showcase circuit depicting Alice -> (Eve) -> Bob for visualization."""
    m = min(len(alice_bits), max_qubits)
    qreg = QuantumRegister(m, "photon")
    creg_bob = ClassicalRegister(m, "bob")
    if any(eve_intercepted[:m]):
        creg_eve = ClassicalRegister(m, "eve")
        qc = QuantumCircuit(qreg, creg_eve, creg_bob, name="BB84_Channel_With_Eve")
    else:
        creg_eve = None
        qc = QuantumCircuit(qreg, creg_bob, name="BB84_Channel_Secure")

    # Stage 1: Alice state preparation
    for i in range(m):
        if alice_bits[i] == 1:
            qc.x(qreg[i])
        if alice_bases[i] == "X":
            qc.h(qreg[i])
    qc.barrier()

    # Stage 2: Eve intercept-resend (if present on any showcase qubit)
    if creg_eve is not None:
        for i in range(m):
            if eve_intercepted[i]:
                if eve_bases[i] == "X":
                    qc.h(qreg[i])
                qc.measure(qreg[i], creg_eve[i])
                qc.reset(qreg[i])
                if eve_bits[i] == 1:
                    qc.x(qreg[i])
                if eve_bases[i] == "X":
                    qc.h(qreg[i])
        qc.barrier()

    # Stage 3: Bob basis selection & measurement
    for i in range(m):
        if bob_bases[i] == "X":
            qc.h(qreg[i])
        qc.measure(qreg[i], creg_bob[i])

    return qc


def run_bb84_simulation(
    num_qubits: int = 32,
    eve_present: bool = False,
    eve_intercept_rate: float = 1.0,
    sample_fraction: float = 0.25,
    qber_threshold: float = 0.11,
    seed: Optional[int] = None,
) -> Dict[str, Any]:
    """Run a genuine Qiskit-simulated BB84 key exchange protocol."""
    t_start = time.perf_counter()
    rng = random.Random(seed)
    simulator = AerSimulator()

    alice_bits = [rng.randint(0, 1) for _ in range(num_qubits)]
    alice_bases = [rng.choice(["Z", "X"]) for _ in range(num_qubits)]
    bob_bases = [rng.choice(["Z", "X"]) for _ in range(num_qubits)]

    eve_intercepted: List[bool] = [
        (eve_present and rng.random() < eve_intercept_rate) for _ in range(num_qubits)
    ]
    eve_bases: List[Optional[str]] = [
        rng.choice(["Z", "X"]) if intercepted else None for intercepted in eve_intercepted
    ]
    eve_bits: List[Optional[int]] = [None] * num_qubits

    # Stage 1: Simulate Eve's measurements on intercepted photons via Qiskit
    intercepted_indices = [i for i, flag in enumerate(eve_intercepted) if flag]
    if intercepted_indices:
        eve_circuits = []
        for i in intercepted_indices:
            qc = _build_alice_circuit(alice_bits[i], alice_bases[i])
            if eve_bases[i] == "X":
                qc.h(0)
            qc.measure(0, 0)
            eve_circuits.append(qc)
        eve_res = simulator.run(eve_circuits, shots=1, seed_simulator=rng.randint(1, 2**30)).result()
        for idx_pos, photon_idx in enumerate(intercepted_indices):
            measured_bit = int(next(iter(eve_res.get_counts(idx_pos).keys())))
            eve_bits[photon_idx] = measured_bit

    # Stage 2: Simulate Bob's measurements on every arriving photon via Qiskit
    bob_circuits = []
    for i in range(num_qubits):
        if eve_intercepted[i]:
            # Photon was collapsed and re-prepared by Eve
            qc = _build_alice_circuit(eve_bits[i] or 0, eve_bases[i] or "Z")
        else:
            # Photon arrives untouched from Alice
            qc = _build_alice_circuit(alice_bits[i], alice_bases[i])
        if bob_bases[i] == "X":
            qc.h(0)
        qc.measure(0, 0)
        bob_circuits.append(qc)

    bob_res = simulator.run(bob_circuits, shots=1, seed_simulator=rng.randint(1, 2**30)).result()
    bob_bits = [
        int(next(iter(bob_res.get_counts(i).keys()))) for i in range(num_qubits)
    ]

    # Stage 3: Classical basis sifting
    sifted_indices = [i for i in range(num_qubits) if alice_bases[i] == bob_bases[i]]

    # Stage 4: Parameter estimation (QBER check on public sample)
    sample_set = set()
    if len(sifted_indices) >= 2:
        sample_count = max(1, min(len(sifted_indices) - 1, round(len(sifted_indices) * sample_fraction)))
        sample_set = set(rng.sample(sifted_indices, sample_count))
    elif len(sifted_indices) == 1:
        sample_set = set(sifted_indices)

    sample_errors = sum(1 for i in sample_set if alice_bits[i] != bob_bits[i])
    qber = (sample_errors / len(sample_set)) if sample_set else 0.0

    # Total sifted error rate (for educational ground-truth telemetry)
    total_sifted_errors = sum(1 for i in sifted_indices if alice_bits[i] != bob_bits[i])
    true_sifted_qber = (total_sifted_errors / len(sifted_indices)) if sifted_indices else 0.0

    final_indices = [i for i in sifted_indices if i not in sample_set]
    alice_key_bits = "".join(str(alice_bits[i]) for i in final_indices)
    bob_key_bits = "".join(str(bob_bits[i]) for i in final_indices)
    final_key_mismatches = sum(1 for a, b in zip(alice_key_bits, bob_key_bits) if a != b)

    eavesdropper_detected = qber > qber_threshold
    status = "COMPROMISED" if eavesdropper_detected else "SECURE"

    # Build photon-by-photon telemetry table
    photons: List[Dict[str, Any]] = []
    for i in range(num_qubits):
        basis_match = alice_bases[i] == bob_bases[i]
        state_symbol = {
            ("Z", 0): "|0⟩",
            ("Z", 1): "|1⟩",
            ("X", 0): "|+⟩",
            ("X", 1): "|-⟩",
        }[(alice_bases[i], alice_bits[i])]
        role = "discarded"
        if i in sample_set:
            role = "qber_sample"
        elif basis_match:
            role = "final_key"

        photons.append(
            {
                "index": i,
                "alice_bit": alice_bits[i],
                "alice_basis": alice_bases[i],
                "state_sent": state_symbol,
                "eve_intercepted": eve_intercepted[i],
                "eve_basis": eve_bases[i],
                "eve_bit": eve_bits[i],
                "bob_basis": bob_bases[i],
                "bob_bit": bob_bits[i],
                "basis_match": basis_match,
                "bit_error": (alice_bits[i] != bob_bits[i]) if basis_match else False,
                "role": role,
            }
        )

    showcase_qc = _build_showcase_bb84_circuit(
        alice_bits, alice_bases, bob_bases, eve_intercepted, eve_bases, eve_bits, max_qubits=8
    )
    circuit_info = serialize_circuit(
        showcase_qc,
        name=f"BB84 Quantum Channel Circuit (First {min(num_qubits, 8)} of {num_qubits} Photons)",
        note=(
            "Alice encodes bits in Z/X bases; Eve (if active) measures & resends collapsing superposition; "
            "Bob measures in random bases."
        ),
    )

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
    key_hex = f"{int(alice_key_bits, 2):0{(len(alice_key_bits) + 3) // 4}x}" if alice_key_bits else ""

    return {
        "status": status,
        "eavesdropper_detected": eavesdropper_detected,
        "eve_present": eve_present,
        "eve_intercept_rate": eve_intercept_rate,
        "eve_intercepted_count": len(intercepted_indices),
        "num_qubits": num_qubits,
        "sifted_count": len(sifted_indices),
        "sample_count": len(sample_set),
        "sample_errors": sample_errors,
        "qber": round(qber, 4),
        "qber_percent": round(qber * 100.0, 2),
        "true_sifted_qber_percent": round(true_sifted_qber * 100.0, 2),
        "qber_threshold_percent": round(qber_threshold * 100.0, 2),
        "expected_qber_percent": round(25.0 * eve_intercept_rate, 2) if eve_present else 0.0,
        "alice_key_bits": alice_key_bits,
        "bob_key_bits": bob_key_bits,
        "key_length_bits": len(alice_key_bits),
        "key_hex": key_hex,
        "final_key_mismatches": final_key_mismatches,
        "elapsed_ms": elapsed_ms,
        "photons": photons,
        "circuit": circuit_info,
    }


def _derive_keystream(key_bits_str: str, num_bytes: int) -> tuple[bytes, str]:
    """Use pure direct OTP bits when key is long enough, else HKDF/SHA-256 CTR expansion."""
    needed_bits = num_bytes * 8
    if len(key_bits_str) >= needed_bits:
        used_bits = key_bits_str[:needed_bits]
        ks = bytes(int(used_bits[i : i + 8], 2) for i in range(0, needed_bits, 8))
        return ks, "Pure Information-Theoretic One-Time Pad (Direct Quantum Key Bits)"

    # Privacy-amplified SHA-256 counter keystream seeded by the BB84 quantum key
    seed_bytes = key_bits_str.encode("ascii")
    out = bytearray()
    counter = 0
    while len(out) < num_bytes:
        digest = hashlib.sha256(seed_bytes + counter.to_bytes(4, "big")).digest()
        out.extend(digest)
        counter += 1
    return bytes(out[:num_bytes]), "BB84-Seeded SHA-256 Privacy-Amplified Keystream (Key < Message Length)"


def bb84_encrypt_text(plaintext: str, key_bits_str: str) -> Dict[str, Any]:
    """Encrypt plaintext using the shared BB84 quantum key."""
    raw = plaintext.encode("utf-8")
    keystream, scheme = _derive_keystream(key_bits_str, len(raw))
    ct = bytes(a ^ b for a, b in zip(raw, keystream))
    return {
        "ciphertext_hex": ct.hex(),
        "keystream_hex": keystream.hex(),
        "plaintext_hex": raw.hex(),
        "scheme": scheme,
        "message_bits": len(raw) * 8,
        "quantum_key_bits": len(key_bits_str),
        "bit_preview": {
            "plaintext_bits": "".join(f"{b:08b}" for b in raw[:4]),
            "keystream_bits": "".join(f"{b:08b}" for b in keystream[:4]),
            "ciphertext_bits": "".join(f"{b:08b}" for b in ct[:4]),
        },
    }


def bb84_decrypt_text(ciphertext_hex: str, key_bits_str: str) -> Dict[str, Any]:
    """Decrypt ciphertext hex using the shared BB84 quantum key."""
    ct = bytes.fromhex(ciphertext_hex.strip())
    keystream, scheme = _derive_keystream(key_bits_str, len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, keystream))
    return {
        "plaintext": pt.decode("utf-8", errors="replace"),
        "plaintext_hex": pt.hex(),
        "scheme": scheme,
    }
