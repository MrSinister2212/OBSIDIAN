# Changelog — OBSIDIAN Quantum Cryptography & Cryptanalysis Lab

All notable upgrades and changes to **OBSIDIAN** are documented in this file.

## [v2.7.0] — Upgrade #4: Production Quantum-Safe AES-256-GCM Vault

### Added
- **Production Quantum-Safe AES-256-GCM Vault Engine (`backend/quantum/quantum_safe_vault.py`)**:
  - Real, production-grade **OpenSSL AES-256-GCM** authenticated encryption (fresh 96-bit CSPRNG nonces, 128-bit GHASH authentication tags, optional **Associated Authenticated Data — AAD**, UTF-8 text & real binary file encryption up to 2 MB) with three quantum-safe keying modes:
    1. **QRNG 256-Bit Key (`qrng_raw`)**: Executes an 8-qubit Qiskit Hadamard Superposition QRNG circuit ($H^{\otimes 8} \times 32$ shots = 256 quantum bits) XOR-whitened with OS CSPRNG through RFC 5869 **HKDF-SHA256**, paired with a NIST SP 800-22 monobit frequency & Shannon entropy audit.
    2. **BB84 QKD + HKDF-SHA256 (`bb84_qkd`)**: Runs a live Qiskit BB84 quantum channel exchange (or imports a sifted key directly from Tab 02) and distills a 256-bit AES-GCM key via RFC 5869 **HKDF-SHA256** privacy amplification with a per-message 128-bit salt; automatically aborts encryption if Eve pushes QBER above threshold.
    3. **Passphrase PBKDF2-HMAC-SHA256 (`pbkdf2_passphrase`)**: OWASP-grade 600,000-iteration (configurable `100,000`–`1,000,000`) PBKDF2-HMAC-SHA256 with three QRNG passphrase generators (`256-Bit Base64URL`, `32-Char Mixed`, `8-Word Diceware`), live post-quantum Grover entropy analysis, and dual-format output (`OBV1.` Vault envelopes & WebCrypto-interoperable `EOE1.` tokens).
  - Seamless auto-detecting `OBV1.` & `EOE1.` envelope inspector, authenticated decryptor (strict 128-bit GHASH tag & AAD enforcement), and 1-bit ciphertext tamper demonstrator.
- **FastAPI Endpoints & Tab 07 Vault UI (`v2.7 Vault`)**:
  - Added `/api/vault/qrng-key`, `/api/vault/passphrase`, `/api/vault/bb84-key`, `/api/vault/audit`, `/api/vault/encrypt`, `/api/vault/decrypt`, `/api/vault/inspect`, and `/api/vault/tamper` in `backend/main.py` & `backend/schemas.py`, bumping API version to `2.7.0`.
  - Added **Tab 07 (`07 Quantum-Safe Vault`)** in `frontend/index.html`, `frontend/styles.css`, and `frontend/app.js` with emerald production accenting, text/file encryption & `.obv` download/load, live Grover strength meter, 1-click tamper test, cross-tab bridges (`Tab 02 BB84 → Vault` and `Vault EOE1. → Tab 06 Grover`), and live QRNG / BB84 circuit SVG/ASCII/OpenQASM 2.0 inspection.
- **Tests (`tests/test_quantum_safe_vault.py`)**:
  - Added 5 comprehensive unit & API integration tests covering QRNG 256-bit key & passphrase generation, AAD & 1-bit tamper rejection, binary file roundtrip, live BB84 Alice→Bob HKDF decryption & Eve auto-abort, `OBV1.`/`EOE1.` interoperability + Tab 06 Grover resistance, and all 8 `/api/vault/*` routes (**54/54 tests passing**).

---

## [v2.6.0] — Upgrade #3: Iterative QPE (IQPE) Shor Factoring up to 16-Bit RSA ($N \le 65{,}535$)

### Added
- **Beauregard / Kitaev Iterative QPE (IQPE) Shor Factoring Engine (`backend/quantum/rsa_shor.py`)**:
  - Replaced standard $3n$-qubit Parallel QPE with single-counting-qubit **Iterative QPE (IQPE)** using mid-circuit measurement, counting-qubit reset, and semi-classical inverse-QFT phase-feedback rotations $P(-\phi_k)$, cutting qubit requirements from $3n$ down to **$n + 1$** (e.g., **17 qubits vs. 48 qubits** at 16-bit RSA — saving 31 qubits and reducing statevector RAM by **$2^{31}\times$**).
  - Expanded RSA keygen, encryption/decryption, `RSA1.` public tokens, and live local Shor factoring from 8-bit ($N \le 247$) up to **16-bit RSA moduli ($N \le 65{,}535$)**, factoring 16-bit semiprimes like $64{,}507 = 251 \times 257$ and $65{,}311 = 241 \times 271$ in ~1.1 s.
  - Implemented authentic Qiskit dynamic circuits (`build_shor_iqpe_dynamic_circuit` with `qc.reset`, `qc.measure`, and `qc.if_test`) executed on `AerSimulator(method="statevector")` for $N \le 63$, paired with an exact $(n+1)$-qubit L3-cache-batched complex128 statevector IQPE simulator (`_simulate_iqpe_statevector_exact`, ~4–8 MB peak RAM at 16-bit) verified statistically equivalent against Qiskit Aer on both dyadic and non-dyadic phase orders.
  - Added zero-dense-matrix symbolic IQPE blueprint circuits (`build_shor_iqpe_blueprint_circuit`) for interactive SVG, Qiskit ASCII, and OpenQASM 2.0 inspection, prime-factor minimal order reduction (`_minimize_order`), and expanded continued-fraction + LCM period recovery for large orders ($r \sim 30{,}000$).
  - Retained legacy Parallel QPE (`algorithm="qpe"`, $N \le 247$) as a side-by-side comparison mode.
- **FastAPI Schemas, Endpoints & Tab 04 Dashboard (`v2.6 IQPE`)**:
  - Raised RSA modulus limits in `backend/schemas.py` (`n <= 65535`, primes `<= 21845`), added `algorithm` (`iqpe` | `qpe`) to `/api/rsa/shor-attack`, and bumped API version to `2.6.0` in `backend/main.py`.
  - Upgraded **Tab 04 (`04 RSA + 16-Bit IQPE Shor`)** in `frontend/index.html` and `frontend/app.js` with 8 semiprime presets from 4-bit (`15`) through 16-bit (`64,507` and `65,311`), IQPE vs. Legacy QPE mode selector, live qubit & RAM savings badges, and a recycled-qubit mid-circuit phase-feedback telemetry trace.
- **Tests (`tests/test_rsa_shor.py`)**:
  - Added 13 RSA/IQPE tests covering 4-bit to 16-bit moduli ($15$ through $65{,}311$), Qiskit Aer dynamic `reset + if_test` equivalence verification (both $N=15, r=4$ and $N=21, r=6$), legacy QPE comparison & 400 rejection above $247$, and end-to-end 16-bit `/api/rsa/*` API tests (**49/49 tests passing**).

---

## [v2.5.0] — Upgrade #2: Real AES-256-GCM (`EOE1.`) Grover Wordlist & PIN Cracker

### Added
- **Real OpenSSL AES-256-GCM + PBKDF2-SHA256 `EOE1.` Engine (`backend/quantum/aes_gcm_grover.py`)**:
  - Full standards-compliant `EOE1.<base64url(JSON)>` WebCrypto envelope parser, encryptor, and 128-bit GHASH authentication-tag verifier (`A256GCM`, `A192GCM`, `A128GCM`; `PBKDF2-HMAC-SHA256/SHA512/SHA384/SHA1`; configurable iterations up to `1,000,000`).
  - Curated built-in passphrase wordlists (`WORDLIST_256` = $2^8$, `WORDLIST_1024` = $2^{10}$), 3-digit PINs (`000`–`999`, $2^{10}$), full 4-digit PINs (`0000`–`9999`, $2^{14} = 16,384$ states), and custom user-supplied wordlists (up to `4,096` entries).
  - Multi-threaded GIL-free OpenSSL PBKDF2 + 128-bit GHASH tag oracle evaluation paired with genuine **$(k+1)$-qubit Qiskit Grover circuits** on `AerSimulator(method="statevector")` — including **15-qubit, 100-iteration Grover circuits** cracking 4-digit PINs at ~100% probability (**50× speedup**) and custom-wordlist cracking on `600,000`-iteration external `EOE1.` tokens.
  - Zero-solution (`M = 0`) uniform-superposition circuit demonstration proving high-entropy passphrases remain post-quantum resistant.
- **FastAPI Endpoints & Tab 06 Interactive Dashboard (`v2.5 AES-GCM`)**:
  - Added `/api/aes-gcm/encrypt`, `/api/aes-gcm/decrypt`, `/api/aes-gcm/inspect`, and `/api/aes-gcm/grover-crack` in `backend/main.py` & `backend/schemas.py`, plus `cryptography>=43.0.0` in `requirements.txt`.
  - Added **Tab 06 (`06 AES-256-GCM Grover`)** in `frontend/index.html`, `frontend/styles.css`, and `frontend/app.js` with `EOE1.` test token builder & verifier, live envelope inspector, 3 live demo generators, amplitude amplification curve, candidate-to-basis-state histogram, and interactive SVG/ASCII/OpenQASM 2.0 circuit inspector.
- **Tests (`tests/test_aes_gcm_grover.py`)**:
  - Added 4 comprehensive unit and API integration tests covering `EOE1.` roundtrip & tag failure, 256-word / 1,024-word / 3-digit PIN / 15-qubit 4-digit PIN Grover cracking, `600,000`-iteration custom wordlists, and strong-passphrase resistance (**41/41 tests passing**).

---

## [v2.4.2] — Short-Text Near-Unicity Vigenère LM & Targeted Pair Repair

### Added & Improved
- **General English Language Model (`backend/quantum/english_lm.py`)**:
  - Zero-dependency statistical English scorer combining closed 1- and 2-letter word sets, universal English onset/coda phonotactic rules, ~900 core English trigrams, and high-frequency English lexicon + morphology.
- **Short-Text Vigenère Quantum Cracker (`backend/quantum/classical_grover.py`)**:
  - Replaced quadratic chi-squared column ranking (which blew up on rare legitimate letters like `q`, `x`, `z` in 4-letter columns) with smoothed unigram log-likelihood.
  - Added column-depth-weighted Friedman IC scoring + BIC-style sparse-column degrees-of-freedom regularization to eliminate short-text overfitting (`klen=16` over `klen=13`).
  - Added 2-pass 2D adjacent-pair coordinate descent on top-6 candidate lengths plus unknown-word-targeted exact $\mathbb{Z}_{26} \times \mathbb{Z}_{26}$ pair repair on the top candidate length.
- **False-Positive Plaintext Guard (`backend/quantum/multilayer_peeler.py`)**:
  - Integrated `score_english_language_model` into final plaintext verification so bigram-overfit gibberish is rejected instead of triggering false-positive success banners.
- **Regression Test (`tests/test_qnn_multilayer.py`)**:
  - Verified 100% exact 5-layer recovery even on the short 54-letter 13-letter-key **OBSIDIAN BOSS** ciphertext (`Base64 → XOR(0x04) → RepXOR("#9$k!7@") → Q-SPN(12b, Key 3893) → Vigenère("QXZJVWKPBMYFH")` → `"Shadow protocol active: transfer quantum keys to Obsidian Vault 7."`, **37/37 tests passing**).

---

## [v2.4.1] — QNN Evaluation, Hardening & Multi-Layer Adversarial Mastery

### Improved
- **6-Qubit QNN Feature Map & Retrained Weights** (`backend/quantum/qnn_classifier.py`, `backend/quantum/qnn_weights.json`):
  - Repurposed Qubit 2 (`Readability / XOR Linearity`) on hex inputs into a fast NumPy-vectorized **Linear Single-Byte XOR Solvability** discriminator, cleanly separating Single-Byte XOR (including stealth low keys `0x01–0x1F`) from nonlinear Raw Q-SPN ECB/CTR block ciphertexts and Repeating-Key XOR.
  - Added strict `is_valid_unencrypted_hex_payload()` validation so stealth low-key XOR hex strings no longer spoof UTF-8 Hex encoding wrappers.
  - Extended polyalphabetic & multi-byte periodicity detection from `p ≤ 10` to `p ≤ 16`, matching OBSIDIAN's 16-letter Vigenère & 16-byte Repeating-XOR crackers.
  - Retrained via the exact **Quantum Parameter-Shift Rule** + `L-BFGS-B` on hard nested-layer negatives:
    - **Validation Accuracy**: `96.43%` → **`98.39%`** (Qiskit `Statevector` Δ = `2.78e-16`)
    - **Unseen OOD Accuracy (280 samples)**: `95.00%` → **`98.21%`** (`100%` F1 on `plaintext`, `xor_single`, `encoding`)
    - **`QSPN1.` ECB Detection**: `36.0%` → **`100.0%`** (25/25); Short-text OOD (26–48 chars): `75.0%` → **`90.0%`**.
- **Hardened Multi-Layer Onion Peeler & Quantum Crackers** (`backend/quantum/multilayer_peeler.py`, `backend/quantum/classical_grover.py`):
  - Added `QSPN1.` prefix-crib + hex-body column scoring and pure-hex column scoring inside `_peel_xor_repeating_qnn_grover`, enabling batched 9-qubit Grover cracking of arbitrary/symbol Repeating-Key XOR keys (e.g. `"#9$k!7@"`, `"KRAKEN"`) wrapping `QSPN1.` tokens, plus anti-overfit guards on sparse columns.
  - Added `_peel_qspn_qnn_grover` supporting both `QSPN1.` tokens (3–16 bits, up to 65,536 keys) with inner-layer-aware scoring AND **Raw Q-SPN Hex (ECB & CTR) without a `QSPN1.` header**.
  - Added QNN split arbitration (preventing Caesar/Vigenère 51%/49% stalls and pure-hex Base64 fallthroughs) and strict plaintext termination thresholds.
  - Upgraded `estimate_vigenere_key` with continuous English bigram weights + 2D adjacent-pair coordinate-descent refinement for 11–16 letter keywords.
  - Expanded Multi-Layer Stack Builder (`1–6` layers, Q-SPN up to 16-bit) and Recursive Peeler (`max_layers` default `6`, up to `8`) across `backend/schemas.py`, `frontend/index.html`, and `frontend/app.js` (`v2.4.1 QNN`).
- **Evaluation & Automated Tests** (`tests/test_qnn_multilayer.py`):
  - **41-Combination Multi-Layer Benchmark (2L–5L)**: jumped from `38/41 (92.7%)` → **`41/41 (100.0%)` exact recovery** (`100%` QNN top-1 accuracy across every intermediate layer).
  - **15-Case Adversarial Torture Gauntlet**: jumped from `8/15` → **`13/15` exact**, including **5-Layer OBSIDIAN BOSS** (`Vigenère(13) → Q-SPN(12b) → RepXOR("#9$k!7@") → Stealth XOR(0x04) → Base64`) in `1.77 s` and **5-Layer 16-Bit Q-SPN (65,536-key)** stacks in `2.19 s`.
  - Added `test_hardened_v241_adversarial_stacks_and_obsidian_boss` (**37/37 pytest tests passing**).

---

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
