"""Module 4: Small-Key RSA Cryptosystem & Shor's Algorithm Quantum Factoring Circuit.

Implements:
1. Small-key RSA key generation, UTF-8 text chunk encryption, and decryption.
2. Authentic Qiskit Quantum Order-Finding (Shor's Algorithm):
   - Quantum Phase Estimation (QPE) with controlled modular-multiplication unitaries
     c-U^{2^k}: |c>|y> -> |c>|(a^{2^k} * y) mod N>
   - Explicit Inverse Quantum Fourier Transform (QFT^dagger) with controlled-phase & SWAP gates
   - Continued-fractions post-processing to extract multiplicative order r
   - Factor recovery p, q = gcd(a^{r/2} +/- 1, N), private key d recovery, and ciphertext decryption.
"""

from __future__ import annotations

from fractions import Fraction
import math
import random
import time
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister
from qiskit.circuit.library import UnitaryGate
from qiskit_aer import AerSimulator

from backend.quantum.circuit_utils import serialize_circuit


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    limit = int(math.isqrt(n))
    for i in range(3, limit + 1, 2):
        if n % i == 0:
            return False
    return True


def generate_rsa_keys(p: int, q: int, e: Optional[int] = None) -> Dict[str, Any]:
    """Generate small-key RSA parameters (N, e, d, phi) suitable for Shor's quantum simulation."""
    if not is_prime(p) or not is_prime(q):
        raise ValueError("Both p and q must be prime numbers.")
    if p == q:
        raise ValueError("Primes p and q must be distinct.")
    if p < 3 or q < 3:
        raise ValueError("Use odd primes >= 3 (e.g., 3, 5, 7, 11, 13, 17, 19).")

    n = p * q
    if n > 247:
        raise ValueError("Modulus N = p * q must be <= 247 for real-time Qiskit QPE simulation.")

    phi = (p - 1) * (q - 1)

    if e is None:
        # Prefer an exponent e >= 3 coprime to phi where d != e if possible
        fallback_e = None
        chosen_e = None
        for cand in range(3, phi, 2):
            if math.gcd(cand, phi) == 1:
                d_cand = pow(cand, -1, phi)
                if fallback_e is None:
                    fallback_e = cand
                if d_cand != cand:
                    chosen_e = cand
                    break
        e = chosen_e if chosen_e is not None else fallback_e
        if e is None:
            raise ValueError(f"Could not find a valid public exponent for phi={phi}")
    else:
        if not (1 < e < phi) or math.gcd(e, phi) != 1:
            raise ValueError(f"Public exponent e={e} must satisfy 1 < e < {phi} and gcd(e, {phi}) == 1.")

    d = pow(e, -1, phi)
    chunk_bits = min(8, int(math.floor(math.log2(n))))

    return {
        "p": p,
        "q": q,
        "n": n,
        "phi": phi,
        "e": e,
        "d": d,
        "public_key": {"e": e, "n": n},
        "private_key": {"d": d, "n": n},
        "modulus_bits": n.bit_length(),
        "chunk_bits": chunk_bits,
        "max_block_value": (1 << chunk_bits) - 1,
    }


def format_rsa_token(
    n: int,
    e: int,
    chunk_bits: int,
    original_byte_length: int,
    ciphertext_blocks: List[int],
) -> str:
    """Create a self-contained public RSA ciphertext token (contains NO private key d or factors p, q)."""
    blocks_csv = ",".join(str(c) for c in ciphertext_blocks)
    return f"RSA1.{n}.{e}.{chunk_bits}.{original_byte_length}.{blocks_csv}"


def parse_rsa_token(token: str) -> Dict[str, Any]:
    """Parse an RSA1.<n>.<e>.<chunk_bits>.<byte_len>.<blocks> public ciphertext token."""
    parts = token.strip().split(".")
    if len(parts) != 6 or parts[0] != "RSA1":
        raise ValueError("Invalid RSA1 token format. Expected: RSA1.<n>.<e>.<chunk_bits>.<len>.<blocks>")
    n = int(parts[1])
    e = int(parts[2])
    chunk_bits = int(parts[3])
    byte_len = int(parts[4])
    blocks = [int(x.strip()) for x in parts[5].split(",") if x.strip() != ""]
    if not blocks:
        raise ValueError("RSA1 token contains no ciphertext blocks.")
    return {
        "n": n,
        "e": e,
        "chunk_bits": chunk_bits,
        "original_byte_length": byte_len,
        "ciphertext_blocks": blocks,
    }


def rsa_encrypt_text(plaintext: str, e: int, n: int) -> Dict[str, Any]:
    """Encrypt UTF-8 plaintext in chunk_bits-wide integer blocks using RSA c = m^e mod N."""
    if n < 15:
        raise ValueError("Modulus N must be >= 15.")
    raw = plaintext.encode("utf-8")
    chunk_bits = min(8, int(math.floor(math.log2(n))))

    bitstream = "".join(f"{b:08b}" for b in raw)
    rem = len(bitstream) % chunk_bits
    if rem != 0:
        bitstream += "0" * (chunk_bits - rem)

    m_blocks = [int(bitstream[i : i + chunk_bits], 2) for i in range(0, len(bitstream), chunk_bits)]
    c_blocks = [pow(m, e, n) for m in m_blocks]
    token = format_rsa_token(n, e, chunk_bits, len(raw), c_blocks)

    return {
        "e": e,
        "n": n,
        "chunk_bits": chunk_bits,
        "original_byte_length": len(raw),
        "plaintext_blocks": m_blocks,
        "ciphertext_blocks": c_blocks,
        "ciphertext_str": ",".join(str(c) for c in c_blocks),
        "encrypted_token": token,
        "block_count": len(c_blocks),
    }


def rsa_decrypt_text(
    ciphertext_blocks: List[int],
    d: int,
    n: int,
    chunk_bits: int,
    original_byte_length: int,
) -> Dict[str, Any]:
    """Decrypt RSA integer ciphertext blocks using m = c^d mod N."""
    m_blocks = [pow(c, d, n) for c in ciphertext_blocks]
    mask = (1 << chunk_bits) - 1
    bitstream = "".join(f"{(m & mask):0{chunk_bits}b}" for m in m_blocks)
    bitstream = bitstream[: original_byte_length * 8]

    out = bytearray()
    for i in range(0, len(bitstream), 8):
        chunk = bitstream[i : i + 8]
        if len(chunk) == 8:
            out.append(int(chunk, 2))

    return {
        "plaintext": bytes(out).decode("utf-8", errors="replace"),
        "plaintext_hex": bytes(out).hex(),
        "recovered_blocks": m_blocks,
    }


def _controlled_modmul_gate(a_pow: int, n: int, nw: int, label: str) -> UnitaryGate:
    """Build exact controlled modular multiplication unitary on (work[0..nw-1], ctrl).

    In Qiskit little-endian qubit order with ctrl as MSB:
      - ctrl == 0 (indices 0..d-1): Identity on work register
      - ctrl == 1 (indices d..2d-1): |y> -> |(a_pow * y) mod N> for 0 <= y < N, else |y>
    Because gcd(a_pow, N) == 1, this mapping is a bijection (pure permutation -> strictly unitary).
    """
    d = 1 << nw
    cu = np.zeros((2 * d, 2 * d), dtype=complex)
    # Identity block when control == 0
    for y in range(d):
        cu[y, y] = 1.0
    # Modular multiplication permutation block when control == 1
    for y in range(d):
        target = (a_pow * y) % n if y < n else y
        cu[d + target, d + y] = 1.0
    return UnitaryGate(cu, label=label, check_input=False)


def _append_inverse_qft(qc: QuantumCircuit, qubits: List[Any]) -> None:
    """Append explicit Inverse Quantum Fourier Transform (QFT^dagger) using SWAP, CP, H gates."""
    n = len(qubits)
    for i in range(n // 2):
        qc.swap(qubits[i], qubits[n - 1 - i])
    for j in range(n):
        for m in range(j):
            angle = -math.pi / float(1 << (j - m))
            qc.cp(angle, qubits[m], qubits[j])
        qc.h(qubits[j])


def build_shor_qpe_circuit(a: int, n: int, n_count: Optional[int] = None) -> QuantumCircuit:
    """Build the Qiskit Quantum Phase Estimation circuit for Shor's Order-Finding of a mod N."""
    nw = n.bit_length()
    if n_count is None:
        # Use enough counting qubits to resolve periods accurately while keeping simulation fast (<1s)
        n_count = min(2 * nw, 10) if nw >= 5 else 8

    c_reg = QuantumRegister(n_count, "count")
    w_reg = QuantumRegister(nw, "work")
    m_reg = ClassicalRegister(n_count, "phase")
    qc = QuantumCircuit(c_reg, w_reg, m_reg, name=f"Shor_QPE_N{n}_a{a}")

    # 1. Superposition on counting register & |1> eigenstate initialization on work register
    qc.h(c_reg)
    qc.x(w_reg[0])
    qc.barrier()

    # 2. Controlled modular exponentiation U^{2^k}
    for k in range(n_count):
        a_pow = pow(a, 1 << k, n)
        if a_pow != 1:
            gate = _controlled_modmul_gate(a_pow, n, nw, label=f"c-U({a}^{1 << k})")
            qc.append(gate, list(w_reg) + [c_reg[k]])
    qc.barrier()

    # 3. Inverse QFT on counting register
    _append_inverse_qft(qc, list(c_reg))
    qc.barrier()

    # 4. Measure phase register
    qc.measure(c_reg, m_reg)
    return qc


def _extract_order_from_counts(
    counts: Dict[str, int],
    n_count: int,
    a: int,
    n: int,
    shots: int,
) -> Tuple[Optional[int], List[Dict[str, Any]]]:
    """Run continued-fractions post-processing on measured QPE phases to recover order r."""
    denom_full = 1 << n_count
    sorted_counts = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)

    phase_peaks: List[Dict[str, Any]] = []
    candidate_denoms: List[int] = []
    verified_orders: List[int] = []

    for bitstr, cnt in sorted_counts[:16]:
        measured_int = int(bitstr, 2)
        phase = measured_int / denom_full
        frac = Fraction(measured_int, denom_full).limit_denominator(n)
        r_cand = frac.denominator
        is_valid_r = (r_cand > 1) and (pow(a, r_cand, n) == 1)

        if r_cand > 1:
            candidate_denoms.append(r_cand)
        if is_valid_r:
            verified_orders.append(r_cand)

        phase_peaks.append(
            {
                "bitstring": bitstr,
                "measured_int": measured_int,
                "phase": round(phase, 5),
                "fraction": f"{frac.numerator}/{frac.denominator}",
                "candidate_r": r_cand,
                "counts": cnt,
                "probability": round(cnt / shots, 4),
                "satisfies_order": is_valid_r,
            }
        )

    # Check direct verified orders first (take smallest valid r > 0)
    if verified_orders:
        best_r = min(verified_orders)
        # Ensure it's the minimal period by checking its divisors
        for div in range(2, best_r):
            if best_r % div == 0 and pow(a, div, n) == 1:
                best_r = div
                break
        return best_r, phase_peaks

    # Standard Shor classical post-processing: check LCM of pairs of top denominators & small multiples
    top_denoms = [d for d in candidate_denoms[:8] if d > 1]
    extra_candidates: List[int] = []
    for d in top_denoms:
        for mult in (2, 3, 4):
            if d * mult <= n:
                extra_candidates.append(d * mult)
    for i in range(len(top_denoms)):
        for j in range(i + 1, len(top_denoms)):
            lcm_val = math.lcm(top_denoms[i], top_denoms[j])
            if lcm_val <= n:
                extra_candidates.append(lcm_val)

    valid_extra = [r for r in extra_candidates if r > 1 and pow(a, r, n) == 1]
    if valid_extra:
        best_r = min(valid_extra)
        for div in range(2, best_r):
            if best_r % div == 0 and pow(a, div, n) == 1:
                best_r = div
                break
        return best_r, phase_peaks

    return None, phase_peaks


def run_shor_attack(
    n: Optional[int] = None,
    e: Optional[int] = None,
    a: Optional[int] = None,
    shots: int = 1024,
    ciphertext_blocks: Optional[List[int]] = None,
    chunk_bits: Optional[int] = None,
    original_byte_length: Optional[int] = None,
    encrypted_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Factor RSA modulus N using Qiskit Shor's Algorithm QPE circuit and break RSA."""
    t_start = time.perf_counter()

    if encrypted_token and encrypted_token.strip():
        parsed = parse_rsa_token(encrypted_token)
        n = parsed["n"]
        e = parsed["e"]
        chunk_bits = parsed["chunk_bits"]
        original_byte_length = parsed["original_byte_length"]
        ciphertext_blocks = parsed["ciphertext_blocks"]

    if n is None:
        raise ValueError("Provide either target modulus N or a pasted RSA1 encrypted token.")

    if n < 15 or n > 247:
        raise ValueError("N must be between 15 and 247 for real-time Qiskit Shor simulation.")
    if n % 2 == 0:
        raise ValueError("N must be an odd composite number (RSA modulus).")
    if is_prime(n):
        raise ValueError(f"N={n} is prime; Shor's algorithm factors composite moduli N = p * q.")

    # Check if N is a prime power (edge case)
    for base in range(3, int(math.isqrt(n)) + 1):
        val = base * base
        while val < n:
            val *= base
        if val == n:
            raise ValueError(f"N={n} is a prime power ({base}^k), not a standard RSA semiprime p*q.")

    simulator = AerSimulator(method="statevector")
    nw = n.bit_length()
    n_count = min(2 * nw, 10) if nw >= 5 else 8

    # Build list of candidate bases a to attempt
    if a is not None:
        if not (1 < a < n):
            raise ValueError(f"Base a must satisfy 1 < a < {n}.")
        candidate_bases = [a]
    else:
        coprimes = [cand for cand in range(2, n - 1) if math.gcd(cand, n) == 1]
        rng = random.Random()
        rng.shuffle(coprimes)
        candidate_bases = coprimes[:8]

    attempts_log: List[Dict[str, Any]] = []
    final_factors: Optional[Tuple[int, int]] = None
    final_a = candidate_bases[0]
    final_r: Optional[int] = None
    final_peaks: List[Dict[str, Any]] = []
    final_qc: Optional[QuantumCircuit] = None

    for cand_a in candidate_bases:
        g = math.gcd(cand_a, n)
        if g > 1:
            # Lucky classical GCD hit
            p_found, q_found = sorted((g, n // g))
            final_factors = (p_found, q_found)
            final_a = cand_a
            attempts_log.append(
                {
                    "a": cand_a,
                    "method": "classical_gcd_shortcut",
                    "order_r": None,
                    "outcome": f"gcd({cand_a}, {n}) = {g} found factor immediately!",
                    "success": True,
                }
            )
            # Still build a QPE circuit with a coprime base for circuit visualization if none exists
            break

        # Run genuine Qiskit Quantum Phase Estimation circuit!
        qc = build_shor_qpe_circuit(cand_a, n, n_count=n_count)
        result = simulator.run(qc, shots=shots).result()
        counts = result.get_counts()

        r_found, peaks = _extract_order_from_counts(counts, n_count, cand_a, n, shots)
        final_qc = qc
        final_peaks = peaks
        final_a = cand_a
        final_r = r_found

        if r_found is None:
            attempts_log.append(
                {
                    "a": cand_a,
                    "method": "quantum_qpe",
                    "order_r": None,
                    "outcome": "Continued fractions did not isolate period r; retrying with a new base.",
                    "success": False,
                }
            )
            continue

        if r_found % 2 != 0:
            attempts_log.append(
                {
                    "a": cand_a,
                    "method": "quantum_qpe",
                    "order_r": r_found,
                    "outcome": f"Found odd order r={r_found} (cannot compute a^(r/2)); retrying.",
                    "success": False,
                }
            )
            continue

        half_pow = pow(cand_a, r_found // 2, n)
        if half_pow == 1 or half_pow == n - 1:
            attempts_log.append(
                {
                    "a": cand_a,
                    "method": "quantum_qpe",
                    "order_r": r_found,
                    "outcome": f"Trivial square root a^(r/2) ≡ {half_pow} (mod {n}); retrying.",
                    "success": False,
                }
            )
            continue

        f1 = math.gcd(half_pow - 1, n)
        f2 = math.gcd(half_pow + 1, n)
        factors = [f for f in (f1, f2) if 1 < f < n]
        if factors:
            p_found = factors[0]
            q_found = n // p_found
            if p_found * q_found == n and p_found > 1 and q_found > 1:
                final_factors = tuple(sorted((p_found, q_found)))  # type: ignore[assignment]
                attempts_log.append(
                    {
                        "a": cand_a,
                        "method": "quantum_qpe",
                        "order_r": r_found,
                        "a_half_mod_n": half_pow,
                        "outcome": (
                            f"Found even order r={r_found}; gcd({half_pow}±1, {n}) -> "
                            f"p={final_factors[0]}, q={final_factors[1]}!"
                        ),
                        "success": True,
                    }
                )
                break

        attempts_log.append(
            {
                "a": cand_a,
                "method": "quantum_qpe",
                "order_r": r_found,
                "outcome": f"No non-trivial factor from gcd({half_pow}±1, {n}); retrying.",
                "success": False,
            }
        )

    # Fallback circuit for visualization if lucky GCD shortcut bypassed QPE
    if final_qc is None:
        coprime_vis = next(c for c in range(2, n) if math.gcd(c, n) == 1)
        final_qc = build_shor_qpe_circuit(coprime_vis, n, n_count=n_count)

    # Recover private key d and decrypt ciphertext if factors were found
    recovered_p: Optional[int] = None
    recovered_q: Optional[int] = None
    recovered_phi: Optional[int] = None
    recovered_d: Optional[int] = None
    decrypted_plaintext: Optional[str] = None

    if final_factors is not None:
        recovered_p, recovered_q = final_factors
        recovered_phi = (recovered_p - 1) * (recovered_q - 1)
        if e is not None and math.gcd(e, recovered_phi) == 1:
            recovered_d = pow(e, -1, recovered_phi)
            if ciphertext_blocks and chunk_bits and original_byte_length:
                dec = rsa_decrypt_text(
                    ciphertext_blocks=ciphertext_blocks,
                    d=recovered_d,
                    n=n,
                    chunk_bits=chunk_bits,
                    original_byte_length=original_byte_length,
                )
                decrypted_plaintext = dec["plaintext"]

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    circuit_info = serialize_circuit(
        final_qc,
        name=f"Shor's Quantum Period-Finding Circuit (N={n}, a={final_a}, {n_count} count + {nw} work qubits)",
        note=(
            f"QPE circuit applies Hadamards, {n_count} controlled modular-multiplication gates c-U({final_a}^(2^k) mod {n}), "
            f"and an explicit {n_count}-qubit Inverse QFT."
        ),
    )

    return {
        "success": final_factors is not None,
        "n": n,
        "a_used": final_a,
        "order_r": final_r,
        "recovered_p": recovered_p,
        "recovered_q": recovered_q,
        "recovered_phi": recovered_phi,
        "public_e": e,
        "recovered_d": recovered_d,
        "decrypted_plaintext": decrypted_plaintext,
        "counting_qubits": n_count,
        "work_qubits": nw,
        "total_qubits": n_count + nw,
        "shots": shots,
        "attempts": attempts_log,
        "phase_peaks": final_peaks,
        "elapsed_ms": elapsed_ms,
        "circuit": circuit_info,
    }
