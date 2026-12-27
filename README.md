# OBSIDIAN

**Interactive Quantum Cryptography & Quantum Circuit Cryptanalysis Lab** powered by **Qiskit**, **Qiskit Aer**, and **FastAPI**.

## Features & Modules

1. **Symmetric Encryptor + 16-Bit & Multi-Circuit Grover's Algorithm Quantum Brute-Force**
   - Implements a reversible Toffoli-cascade + CNOT-diffusion block cipher $E_k(P) = S_1(S_0(P) \oplus k)$ supporting configurable **3–16 bit keys (up to 65,536 keys!)** in **CTR** and **ECB** modes, plus **Single-Byte XOR (8-bit hex/Base64)**, **Multi-Byte Repeating-Key XOR**, **Caesar / ROT-N**, and **Vigenère** ciphers.
   - **Ciphertext-Only Grover Brute-Force (Paste Any Ciphertext)**: Paste any encrypted text (`QSPN1.` 3–16 bit token, raw Q-SPN hex—even with unknown nonce for $\le 5$-bit keys—8-bit or Multi-Byte Repeating-Key XOR hex/Base64, Caesar, or Vigenère text) with **zero plaintext required**.
     - **16-bit Q-SPN**: Runs a 17-qubit, 201-iteration Qiskit Grover circuit (~163× speedup over classical average) with vectorized NumPy key sweeping.
     - **Multi-Byte XOR & Vigenère**: Estimates key length via normalized Hamming distance / Friedman Index of Coincidence + coordinate-descent refinement, then executes **$L$ batched parallel Qiskit Grover circuits** (9q per XOR byte / 6q per Vigenère letter) to recover the entire keyword.
   - **Post-Quantum / High-Bit Cipher Detection**: Automatically detects structured modern ciphertexts (`EOE1.` AES-256-GCM + PBKDF2, OpenSSL `Salted__`, Fernet `gAAAAA`, OpenPGP) and displays a classical vs. Grover quantum feasibility report instead of false positives.
   - **Known-Plaintext Reversible Oracle Mode**: Runs a $(2n+1)$-qubit reversible gate oracle (3–8 bits) or $(n+1)$-qubit scalable phase oracle (9–16 bits).
   - Plots **Qiskit simulated vs. theoretical amplitude amplification** $\sin^2((2t+1)\theta)$ and key measurement histograms.

2. **BB84 Quantum Key Distribution (QKD) + OTP Encryption**
   - Simulates individual polarized photons across $Z$ ($|0\rangle, |1\rangle$) and $X$ ($|+\rangle, |-\rangle$) bases on `AerSimulator`.
   - Configurable **Eve intercept-resend eavesdropper** demonstrating quantum state collapse, QBER spikes (~25% at 100% interception), automatic channel abort, photon-by-photon telemetry, and quantum-key OTP encryption/decryption.

3. **Quantum One-Time Pad (QOTP)**
   - Encrypts arbitrary single-qubit quantum states via Pauli gates $X^a Z^b |\psi\rangle$ and decrypts via $Z^{b'} X^{a'}$.
   - Renders **3 synchronized 3D Bloch spheres** (Original → Encrypted → Decrypted), computes exact state fidelity, and verifies information-theoretic secrecy via the ensemble density matrix $\rho_{\text{avg}} = I/2$ (von Neumann entropy = 1.0 bit).
   - Includes a **Multi-Qubit Text QOTP** mode with alternating $Z/X$ basis encoding so both Pauli-$X$ and Pauli-$Z$ keys are physically required.

4. **Up to 16-Bit RSA + Iterative QPE (IQPE) Shor's Algorithm Quantum Factoring**
   - Generates up to **16-bit RSA keypairs ($N = p \cdot q \le 65{,}535$)**, encrypts/decrypts UTF-8 text blocks, and produces copyable `RSA1.` public ciphertext tokens.
   - Executes **Beauregard / Kitaev Iterative Quantum Phase Estimation (IQPE)** recycling a single counting qubit via mid-circuit measurement, reset, and semi-classical inverse-QFT phase-feedback rotations $P(-\phi_k)$ — cutting qubit requirements from $3n$ down to **$n + 1$** (e.g., **17 qubits vs. 48 qubits** at 16-bit RSA, a $2^{31}\times$ RAM reduction!), alongside legacy Parallel QPE comparison mode ($N \le 247$).
   - Extracts multiplicative order $r$ via continued fractions + LCM period combination, displays the live recycled-qubit feedback trace, recovers prime factors $(p, q)$ and private key $d$, and auto-decrypts intercepted `RSA1.` ciphertext.

5. **6-Qubit Variational QNN Cipher Classifier & Recursive Multi-Layer Onion Peeler (Tab 5)**
   - Real **6-qubit Qiskit Parameterized Quantum Circuit** (`RY/CZ` angle feature map + 3 trainable `RY/RZ + CNOT` variational layers with data re-uploading = 36 learned quantum gate angles) trained via the exact **Quantum Parameter-Shift Rule** across **7 cipher classes** (`plaintext`, `caesar`, `vigenere`, `xor_single`, `xor_repeating`, `encoding`, `qspn_block`) — achieving **98.4% validation / 98.2% unseen OOD accuracy** and **41/41 (100%)** on multi-layer stack combinations.
   - **Multi-Layer Encryption Stack Builder**: Stack 1–6 custom layers (including up to 16-bit Q-SPN, Vigenère, Repeating-Key XOR, Single-Byte XOR, Caesar, Hex, and Base64).
   - **Recursive QNN + Grover Onion Peeler**: Uses the QNN to identify each outer layer (peeling up to 8 layers deep), launches QNN-aware Grover circuits to recover that layer's key even over nested ciphers, stealth low-key XOR, `QSPN1.` tokens under Repeating-Key XOR, and raw Q-SPN ECB/CTR hex without headers—showing live training curves, a 7×7 confusion matrix, and the full recovered key chain.

6. **Real AES-256-GCM (`EOE1.`) Grover Wordlist & PIN Cracker (Tab 6)**
   - Standards-compliant OpenSSL **AES-256-GCM + PBKDF2-HMAC-SHA256 (`EOE1.`)** token builder, verifier, and envelope inspector.
   - Demonstrates how weak human passphrases or 3–4 digit PINs collapse AES-256 ($2^{256}$) down to $N = 2^k$ states, executing genuine **$(k+1)$-qubit Qiskit Grover circuits** (up to **15 qubits / 16,384 states / 100 iterations** for 4-digit PINs `0000`–`9999`, plus 256/1,024-word dictionaries and custom wordlists on up to `600,000`-iteration tokens) with the 128-bit GHASH tag as an exact oracle.

7. **Production Quantum-Safe AES-256-GCM Vault (Tab 7)**
   - Real production-grade **OpenSSL AES-256-GCM** encryptor & decryptor supporting UTF-8 messages and binary files (up to 2 MB), fresh 96-bit CSPRNG nonces, 128-bit GHASH authentication tags, optional **Associated Authenticated Data (AAD)**, and a live 1-bit tamper test.
   - Three quantum-safe keying modes: **8-Qubit Hadamard QRNG $\oplus$ OS CSPRNG (HKDF-SHA256)** 256-bit keys with NIST monobit entropy auditing, **BB84 QKD + HKDF-SHA256** privacy amplification (with Eve auto-abort and Tab 02 key import), and **600,000-iteration PBKDF2-HMAC-SHA256** passphrases with live Grover cost auditing and dual `OBV1.` / WebCrypto `EOE1.` output.

8. **Interactive Quantum Circuit Inspector**
   - Color-coded interactive SVG circuit diagrams with gate hover tooltips, Qiskit ASCII schematics, and one-click **OpenQASM 2.0** copy/download across all modules.

## Quick Start

```powershell
# Clone repository
git clone https://github.com/MrSinister2212/OBSIDIAN.git
cd OBSIDIAN

# Create virtual environment and install dependencies
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt

# Launch the web application
.\.venv\Scripts\python.exe run.py
```

Open **http://127.0.0.1:8000** in your browser.

## Running Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```
