# Changelog — OBSIDIAN Quantum Cryptography & Cryptanalysis Lab

All notable upgrades and changes to **OBSIDIAN** are documented in this file.

## [v2.3.0] — Upgrade #1: 16-Bit Grover + Multi-Byte XOR & Vigenère Quantum Cracking

### Added
- **16-Bit Q-SPN & Grover Quantum Brute-Force (65,536 Keys)**:
  - Expanded Q-SPN block cipher (`CTR` & `ECB` modes), `QSPN1.` public tokens, and Grover brute-force attacks from 3–8 bits up to **3–16 bits** (up to 65,536 keys).
  - Implemented NumPy vectorized Q-SPN S-box sweeps (`_sbox_forward_np` / `_sbox_inverse_np`) and checkpointed probability tracking (`_select_checkpoints`) enabling a **17-qubit, 201-iteration Qiskit Grover circuit** to crack 16-bit keys at ~100% probability (**163× speedup** over classical average) in ~650 ms.
  - Added 9–16 bit phase-oracle support in Known-Plaintext `(P₀ → C₀)` Grover mode.
- **Multi-Byte Repeating-Key XOR Quantum Cracker** (`backend/quantum/classical_grover.py`):
  - Cracks 2–16 byte repeating-key XOR ciphertexts (Hex and Base64) using normalized Hamming distance + coordinate-descent refinement and **$L$ batched parallel 9-qubit Qiskit Grover circuits** (1 circuit per key byte).
- **Vigenère Cipher Quantum Cracker** (`backend/quantum/classical_grover.py`):
  - Cracks 2–16 letter Vigenère ciphertexts using Friedman Index of Coincidence + English chi-squared column alignment + 2-pass bigram/word coordinate-descent refinement and **$L$ batched parallel 6-qubit Qiskit Grover circuits** (1 circuit per keyword letter), preserving original case, spaces, and punctuation.
- **Encryptor, Standalone Decryptor & UI (`v2.3`)**:
  - Added Repeating-Key XOR and Vigenère encryption modes, 3–16 bit key slider, keyword-capable Standalone Decryptor, 5 one-click sample encrypted texts (`Q-SPN 16-bit (65K)`, `Multi-Byte XOR`, `Vigenère Text`, `8-bit XOR`, `Caesar`), optional key-length override, and a **Parallel Grover Circuits Key Breakdown** tile strip.
- **Tests**:
  - Added unit and API integration tests for 16-bit Q-SPN COA/KPA Grover, Multi-Byte Repeating-Key XOR (Hex & Base64), and Vigenère batched Grover cracking (**31/31 tests passing**).

---

## [v2.2.0] — Initial OBSIDIAN Release (Baseline on GitHub)

### Added
- Full Qiskit 2.6 + Qiskit Aer 0.18 web application with 4 modules:
  1. Reversible Q-SPN Block Cipher (3–8 bit) + Ciphertext-Only & Known-Plaintext Grover Brute-Force (plus Single-Byte XOR Hex/Base64, Caesar, and Post-Quantum AES-GCM/OpenSSL/Fernet/PGP feasibility analysis).
  2. BB84 Quantum Key Distribution with Eve intercept-resend eavesdropper simulation, QBER detection, photon telemetry, and OTP encryption.
  3. Quantum One-Time Pad (QOTP) with Pauli $X/Z$ circuits, 3 synchronized 3D Canvas Bloch spheres, ensemble density matrix proof ($\rho_{\text{avg}} = I/2$), and multi-qubit Text QOTP.
  4. Small-Key RSA ($N \le 247$) with copyable `RSA1.` tokens and Shor's Algorithm Quantum Phase Estimation (QPE) + Inverse QFT factoring.
- Interactive SVG Quantum Circuit Inspector with gate tooltips, Qiskit ASCII schematics, and OpenQASM 2.0 copy/download.
