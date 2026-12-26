# Changelog — OBSIDIAN Quantum Cryptography & Cryptanalysis Lab

All notable upgrades and changes to **OBSIDIAN** are documented in this file.

## [v2.4.0] — Upgrade #5: 6-Qubit Qiskit QNN Classifier & Recursive Multi-Layer Onion Peeler

### Added
- **6-Qubit Variational Quantum Neural Network (QNN)** (`backend/quantum/qnn_classifier.py`, `backend/quantum/qnn_weights.json`):
  - Angle + CZ ring Feature Map encoding 6 normalized cryptographic statistics (Shannon entropy, Index of Coincidence, bigram readability, hex/block format, Base64/wrapper signature, polyalphabetic periodicity).
  - 3-layer trainable Variational Ansatz (`36` learned `RY`/`RZ` rotation angles + `CNOT` rings + data re-uploading) measuring 12 Pauli-Z/ZZ quantum observables across **7 cipher classes** (`plaintext`, `caesar`, `vigenere`, `xor_single`, `xor_repeating`, `encoding`, `qspn_block`).
  - Trained via the exact **Quantum Parameter-Shift Rule** + SciPy `L-BFGS-B` (**94.6% train / 96.4% validation accuracy**, exact `3.3e-16` match with Qiskit `Statevector`).
- **Multi-Layer Encryption Stack Builder & Recursive QNN + Grover Onion Peeler** (`backend/quantum/multilayer_peeler.py`):
  - Stack 1–5 encryption/encoding layers (`caesar`, `vigenere`, `xor_single`, `xor_repeating`, `qspn`, `base64`, `hex`).
  - Recursively classifies each outer layer with the 6-qubit QNN, runs QNN-aware intermediate Grover crackers (capable of peeling XOR/Repeating-XOR even when wrapping Vigenère, Caesar, or Q-SPN tokens!), and loops until the QNN confirms Plaintext.
- **Tab 5 Interactive Dashboard (`v2.4 QNN`)**, APIs & Favicon (`obsidian_vector.svg`):
  - Added Tab 5 (`05 QNN + Multi-Layer`) with interactive Layer Stack Builder, Recursive Onion-Peeling Timeline, Live Parameter-Shift Retrain Lab with loss/accuracy SVG curves, 7×7 Validation Confusion Matrix heatmap, live 7-class quantum probability bars, and live 6-qubit QNN SVG/ASCII/OpenQASM circuit inspector.
  - Added FastAPI endpoints `/api/qnn/status`, `/api/qnn/train`, `/api/qnn/classify`, `/api/qnn/multilayer/encrypt`, `/api/qnn/multilayer/crack`, and `/favicon.svg` serving `obsidian_vector.svg`.
- **Tests**:
  - Added unit and API integration tests for the 6-qubit QNN classifier, parameter-shift retraining, multi-layer stack builder, recursive onion peeling (3-layer and 4-layer stacks), and `/favicon.svg` (`tests/test_qnn_multilayer.py`, `tests/test_api.py` — **36/36 tests passing**).

---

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
