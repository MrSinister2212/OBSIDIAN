"""Module 3: Quantum One-Time Pad (QOTP) — Qubit-Level Pauli-X & Pauli-Z Circuit Encryption.

For any single-qubit state |psi>, encrypting with a 2-bit classical key (a, b) applies:
    |psi_enc> = X^a Z^b |psi>
Averaging over all 4 equally likely keys (a, b) in {0,1}^2 yields the maximally mixed state:
    rho_avg = (1/4) sum_{a,b} X^a Z^b |psi><psi| Z^b X^a = I / 2
giving information-theoretic secrecy for arbitrary quantum states!

Decryption applies the exact inverse Z^b X^a to recover |psi> with fidelity 1.0.
Also includes a Text QOTP mode encoding alternating bits in Z and X bases so both
Pauli-X and Pauli-Z keys are physically required for faithful decryption.
"""

from __future__ import annotations

import math
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister
from qiskit.quantum_info import DensityMatrix, Operator, Statevector, entropy, state_fidelity
from qiskit_aer import AerSimulator

from backend.quantum.circuit_utils import serialize_circuit

_PAULI_X = np.array([[0, 1], [1, 0]], dtype=complex)
_PAULI_Y = np.array([[0, -1j], [1j, 0]], dtype=complex)
_PAULI_Z = np.array([[1, 0], [0, -1]], dtype=complex)

PRESET_ANGLES: Dict[str, Tuple[float, float, str]] = {
    "zero": (0.0, 0.0, "|0⟩"),
    "one": (math.pi, 0.0, "|1⟩"),
    "plus": (math.pi / 2, 0.0, "|+⟩"),
    "minus": (math.pi / 2, math.pi, "|-⟩"),
    "plus_i": (math.pi / 2, math.pi / 2, "|+i⟩"),
    "minus_i": (math.pi / 2, 3 * math.pi / 2, "|-i⟩"),
}


def _bloch_coords(sv: Statevector) -> Dict[str, float]:
    dm = DensityMatrix(sv).data
    x = float(np.real(np.trace(dm @ _PAULI_X)))
    y = float(np.real(np.trace(dm @ _PAULI_Y)))
    z = float(np.real(np.trace(dm @ _PAULI_Z)))
    return {"x": round(x, 5), "y": round(y, 5), "z": round(z, 5)}


def _format_statevector(sv: Statevector) -> List[Dict[str, Any]]:
    data = sv.data
    out = []
    for idx, amp in enumerate(data):
        out.append(
            {
                "basis": f"|{idx}⟩",
                "real": round(float(np.real(amp)), 5),
                "imag": round(float(np.imag(amp)), 5),
                "probability": round(float(np.abs(amp) ** 2), 5),
            }
        )
    return out


def _prepare_single_qubit(theta: float, phi: float, preset: str) -> QuantumCircuit:
    qc = QuantumCircuit(1)
    if preset == "zero":
        pass
    elif preset == "one":
        qc.x(0)
    elif preset == "plus":
        qc.h(0)
    elif preset == "minus":
        qc.x(0)
        qc.h(0)
    elif preset == "plus_i":
        qc.h(0)
        qc.s(0)
    elif preset == "minus_i":
        qc.h(0)
        qc.sdg(0)
    else:
        if abs(theta) > 1e-9:
            qc.ry(theta, 0)
        if abs(phi) > 1e-9:
            qc.rz(phi, 0)
    return qc


def _measure_z_and_x(base_qc: QuantumCircuit, shots: int) -> Dict[str, Dict[str, float]]:
    sim = AerSimulator()
    qc_z = base_qc.copy()
    qc_z.measure_all()
    qc_x = base_qc.copy()
    qc_x.h(0)
    qc_x.measure_all()
    res = sim.run([qc_z, qc_x], shots=shots).result()
    cz = res.get_counts(0)
    cx = res.get_counts(1)
    return {
        "z_basis": {
            "|0⟩": round(cz.get("0", 0) / shots, 4),
            "|1⟩": round(cz.get("1", 0) / shots, 4),
        },
        "x_basis": {
            "|+⟩": round(cx.get("0", 0) / shots, 4),
            "|-⟩": round(cx.get("1", 0) / shots, 4),
        },
    }


def run_qotp_state_protocol(
    preset: str = "plus",
    theta: float = math.pi / 2,
    phi: float = 0.0,
    key_x: Optional[int] = None,
    key_z: Optional[int] = None,
    decrypt_key_x: Optional[int] = None,
    decrypt_key_z: Optional[int] = None,
    shots: int = 1024,
) -> Dict[str, Any]:
    """Encrypt and decrypt a quantum state with Pauli X^a Z^b QOTP, proving maximal mixing."""
    t_start = time.perf_counter()

    if preset in PRESET_ANGLES:
        theta, phi, state_label = PRESET_ANGLES[preset]
    else:
        state_label = f"Custom(θ={theta:.2f}, φ={phi:.2f})"

    kx = secrets.randbelow(2) if key_x is None else int(key_x)
    kz = secrets.randbelow(2) if key_z is None else int(key_z)
    dx = kx if decrypt_key_x is None else int(decrypt_key_x)
    dz = kz if decrypt_key_z is None else int(decrypt_key_z)

    # 1. Original quantum state
    qc_orig = _prepare_single_qubit(theta, phi, preset)
    sv_orig = Statevector.from_instruction(qc_orig)
    dm_orig = DensityMatrix(sv_orig)

    # 2. Encrypted quantum state: apply Z^kz then X^kx -> X^kx Z^kz |psi>
    qc_enc = qc_orig.copy()
    qc_enc.barrier()
    if kz == 1:
        qc_enc.z(0)
    if kx == 1:
        qc_enc.x(0)
    sv_enc = Statevector.from_instruction(qc_enc)

    # 3. Decrypted quantum state: apply inverse X^dx then Z^dz
    qc_full = qc_enc.copy()
    qc_full.barrier()
    if dx == 1:
        qc_full.x(0)
    if dz == 1:
        qc_full.z(0)
    sv_dec = Statevector.from_instruction(qc_full)

    # Compute ensemble-averaged density matrix over all 4 QOTP keys (proves rho_avg = I/2)
    rho_avg_mat = np.zeros((2, 2), dtype=complex)
    for a in (0, 1):
        for b in (0, 1):
            op_qc = QuantumCircuit(1)
            if b == 1:
                op_qc.z(0)
            if a == 1:
                op_qc.x(0)
            u = Operator(op_qc).data
            rho_avg_mat += 0.25 * (u @ dm_orig.data @ u.conj().T)
    dm_avg = DensityMatrix(rho_avg_mat)
    von_neumann_entropy = float(entropy(dm_avg, base=2))
    # Trace distance from maximally mixed I/2
    diff = rho_avg_mat - 0.5 * np.eye(2)
    trace_distance_from_maximally_mixed = float(0.5 * np.sum(np.linalg.svd(diff, compute_uv=False)))

    fidelity_dec = float(state_fidelity(sv_orig, sv_dec))
    fidelity_enc = float(state_fidelity(sv_orig, sv_enc))

    # Simulated Z & X basis measurement histograms
    meas_orig = _measure_z_and_x(qc_orig, shots)
    meas_enc = _measure_z_and_x(qc_enc, shots)
    meas_dec = _measure_z_and_x(qc_full, shots)

    # Build annotated display circuit with measurement
    display_qc = QuantumCircuit(QuantumRegister(1, "q"), ClassicalRegister(1, "c"), name="QOTP_SingleQubit")
    for inst in qc_full.data:
        display_qc.append(inst.operation, [0])
    display_qc.barrier()
    display_qc.measure(0, 0)

    pauli_label = {(0, 0): "I", (1, 0): "X", (0, 1): "Z", (1, 1): "XZ (iY)"}[(kx, kz)]
    dec_pauli_label = {(0, 0): "I", (1, 0): "X", (0, 1): "Z", (1, 1): "ZX"}[(dx, dz)]

    circuit_info = serialize_circuit(
        display_qc,
        name=f"QOTP Circuit: Prep({state_label}) → Encrypt({pauli_label}) → Decrypt({dec_pauli_label})",
        note="Barriers separate State Prep | QOTP Encryption (X^a Z^b) | QOTP Decryption (Z^b' X^a') | Measurement.",
    )

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    return {
        "preset": preset,
        "state_label": state_label,
        "theta": round(theta, 5),
        "phi": round(phi, 5),
        "encrypt_key": {"x": kx, "z": kz, "bits": f"{kx}{kz}", "operator": pauli_label},
        "decrypt_key": {"x": dx, "z": dz, "bits": f"{dx}{dz}", "operator": dec_pauli_label},
        "keys_match": (kx == dx and kz == dz),
        "original": {
            "bloch": _bloch_coords(sv_orig),
            "amplitudes": _format_statevector(sv_orig),
            "measurements": meas_orig,
        },
        "encrypted": {
            "bloch": _bloch_coords(sv_enc),
            "amplitudes": _format_statevector(sv_enc),
            "measurements": meas_enc,
            "fidelity_to_original": round(fidelity_enc, 5),
        },
        "decrypted": {
            "bloch": _bloch_coords(sv_dec),
            "amplitudes": _format_statevector(sv_dec),
            "measurements": meas_dec,
            "fidelity_to_original": round(fidelity_dec, 5),
        },
        "security_proof": {
            "ensemble_density_matrix_real": [
                [round(float(np.real(rho_avg_mat[r, c])), 5) for c in range(2)] for r in range(2)
            ],
            "von_neumann_entropy_bits": round(von_neumann_entropy, 5),
            "trace_distance_from_maximally_mixed": round(trace_distance_from_maximally_mixed, 6),
            "is_perfectly_mixed": trace_distance_from_maximally_mixed < 1e-6,
        },
        "elapsed_ms": elapsed_ms,
        "circuit": circuit_info,
    }


def _build_qotp_byte_circuit(
    byte_val: int,
    kx_bits: List[int],
    kz_bits: List[int],
    decrypt_kx: Optional[List[int]] = None,
    decrypt_kz: Optional[List[int]] = None,
    include_decrypt: bool = False,
) -> QuantumCircuit:
    """Build an 8-qubit QOTP circuit for one byte (alternating Z/X encoding bases).

    Even qubits encode bits in Z-basis (|0>, |1>) -> sensitive to Pauli-X key.
    Odd qubits encode bits in X-basis (|+>, |->) -> sensitive to Pauli-Z key.
    """
    qreg = QuantumRegister(8, "q")
    creg = ClassicalRegister(8, "c")
    qc = QuantumCircuit(qreg, creg, name="QOTP_Byte_Circuit")

    # 1. Encode byte into 8 qubits (even: Z-basis, odd: X-basis)
    for i in range(8):
        bit = (byte_val >> (7 - i)) & 1
        if bit == 1:
            qc.x(qreg[i])
        if i % 2 == 1:
            qc.h(qreg[i])
    qc.barrier()

    # 2. Apply QOTP Encryption: X^{kx} Z^{kz}
    for i in range(8):
        if kz_bits[i] == 1:
            qc.z(qreg[i])
        if kx_bits[i] == 1:
            qc.x(qreg[i])

    # 3. Optional Decryption: Z^{dz} X^{dx}, then return X-basis qubits to Z-basis
    if include_decrypt and decrypt_kx is not None and decrypt_kz is not None:
        qc.barrier()
        for i in range(8):
            if decrypt_kx[i] == 1:
                qc.x(qreg[i])
            if decrypt_kz[i] == 1:
                qc.z(qreg[i])
    qc.barrier()

    for i in range(8):
        if i % 2 == 1:
            qc.h(qreg[i])
        qc.measure(qreg[i], creg[7 - i])
    return qc


def _parse_or_generate_qotp_keys(num_bits: int, key_hex: Optional[str]) -> Tuple[List[int], List[int], str]:
    """Return (kx_bits, kz_bits, key_hex) with 2 classical key bits per qubit."""
    needed_key_bits = num_bits * 2
    needed_bytes = (needed_key_bits + 7) // 8
    if key_hex:
        raw = bytes.fromhex(key_hex.strip())
        if len(raw) < needed_bytes:
            raise ValueError(f"QOTP key must be at least {needed_bytes} bytes ({needed_key_bits} bits)")
        raw = raw[:needed_bytes]
    else:
        raw = secrets.token_bytes(needed_bytes)

    bitstr = "".join(f"{b:08b}" for b in raw)[:needed_key_bits]
    kx_bits = [int(bitstr[2 * i]) for i in range(num_bits)]
    kz_bits = [int(bitstr[2 * i + 1]) for i in range(num_bits)]
    return kx_bits, kz_bits, raw.hex()


def run_qotp_text_encrypt(
    plaintext: str,
    key_hex: Optional[str] = None,
    wrong_key_test: bool = False,
    shots: int = 256,
) -> Dict[str, Any]:
    """Encrypt UTF-8 text into qubit states using QOTP Pauli-X/Z circuits on AerSimulator."""
    t_start = time.perf_counter()
    raw = plaintext.encode("utf-8")
    num_bits = len(raw) * 8
    kx_bits, kz_bits, used_key_hex = _parse_or_generate_qotp_keys(num_bits, key_hex)

    sim = AerSimulator()

    # Build & run encryption-only circuits (shows what an eavesdropper measuring the quantum channel gets!)
    enc_circuits = []
    dec_circuits = []
    wrong_circuits = []
    wrong_kx = [1 - b for b in kx_bits]
    wrong_kz = [1 - b for b in kz_bits]

    for b_idx, byte_val in enumerate(raw):
        sl = slice(b_idx * 8, (b_idx + 1) * 8)
        enc_circuits.append(_build_qotp_byte_circuit(byte_val, kx_bits[sl], kz_bits[sl], include_decrypt=False))
        dec_circuits.append(
            _build_qotp_byte_circuit(
                byte_val, kx_bits[sl], kz_bits[sl], kx_bits[sl], kz_bits[sl], include_decrypt=True
            )
        )
        if wrong_key_test:
            wrong_circuits.append(
                _build_qotp_byte_circuit(
                    byte_val, kx_bits[sl], kz_bits[sl], wrong_kx[sl], wrong_kz[sl], include_decrypt=True
                )
            )

    enc_res = sim.run(enc_circuits, shots=shots).result()
    dec_res = sim.run(dec_circuits, shots=shots).result()

    ct_bytes = bytearray()
    dec_bytes = bytearray()
    for b_idx in range(len(raw)):
        enc_top = max(enc_res.get_counts(b_idx).items(), key=lambda kv: kv[1])[0]
        dec_top = max(dec_res.get_counts(b_idx).items(), key=lambda kv: kv[1])[0]
        ct_bytes.append(int(enc_top, 2))
        dec_bytes.append(int(dec_top, 2))

    wrong_key_plaintext: Optional[str] = None
    if wrong_key_test:
        w_res = sim.run(wrong_circuits, shots=shots).result()
        w_bytes = bytearray()
        for b_idx in range(len(raw)):
            w_top = max(w_res.get_counts(b_idx).items(), key=lambda kv: kv[1])[0]
            w_bytes.append(int(w_top, 2))
        wrong_key_plaintext = bytes(w_bytes).decode("utf-8", errors="replace")

    showcase_qc = dec_circuits[0]
    circuit_info = serialize_circuit(
        showcase_qc,
        name="QOTP 8-Qubit Text Byte Circuit (Byte 0: Alternating Z/X Basis + Pauli X/Z Key)",
        note=(
            "Even qubits use Z-basis (protected by Pauli-X key); odd qubits use X-basis (protected by Pauli-Z key). "
            "Barriers mark Encoding | QOTP Encryption | QOTP Decryption | Measurement."
        ),
    )

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    return {
        "plaintext_length_bytes": len(raw),
        "num_qubits_total": num_bits,
        "key_bits_total": num_bits * 2,
        "key_hex": used_key_hex,
        "ciphertext_hex": bytes(ct_bytes).hex(),
        "verified_decrypted_plaintext": bytes(dec_bytes).decode("utf-8", errors="replace"),
        "roundtrip_exact": (bytes(dec_bytes) == raw),
        "wrong_key_plaintext": wrong_key_plaintext,
        "elapsed_ms": elapsed_ms,
        "circuit": circuit_info,
    }


def run_qotp_text_decrypt(ciphertext_hex: str, key_hex: str, num_bits: int) -> Dict[str, Any]:
    """Decrypt a QOTP channel measurement ciphertext hex using the 2-bit-per-qubit QOTP key."""
    ct_raw = bytes.fromhex(ciphertext_hex.strip())
    kx_bits, kz_bits, _ = _parse_or_generate_qotp_keys(num_bits, key_hex)
    sim = AerSimulator()

    circuits = []
    for b_idx, c_byte in enumerate(ct_raw):
        sl = slice(b_idx * 8, (b_idx + 1) * 8)
        qreg = QuantumRegister(8, "q")
        creg = ClassicalRegister(8, "c")
        qc = QuantumCircuit(qreg, creg, name="QOTP_Decrypt_Byte")
        # Re-encode intercepted ciphertext state in its measurement basis, then apply inverse QOTP Pauli key
        for i in range(8):
            c_bit = (c_byte >> (7 - i)) & 1
            if c_bit == 1:
                qc.x(qreg[i])
            if i % 2 == 1:
                qc.h(qreg[i])
        qc.barrier()
        # Apply inverse Pauli-X (for Z-basis even qubits) and Pauli-Z (for X-basis odd qubits)
        for i in range(8):
            if kx_bits[b_idx * 8 + i] == 1:
                qc.x(qreg[i])
            if kz_bits[b_idx * 8 + i] == 1:
                qc.z(qreg[i])
        qc.barrier()
        for i in range(8):
            if i % 2 == 1:
                qc.h(qreg[i])
            qc.measure(qreg[i], creg[7 - i])
        circuits.append(qc)

    res = sim.run(circuits, shots=128).result()
    out = bytearray()
    for b_idx in range(len(ct_raw)):
        top = max(res.get_counts(b_idx).items(), key=lambda kv: kv[1])[0]
        out.append(int(top, 2))

    return {
        "plaintext": bytes(out).decode("utf-8", errors="replace"),
        "plaintext_hex": bytes(out).hex(),
    }
