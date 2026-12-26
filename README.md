# OBSIDIAN

**Interactive Quantum Cryptography & Quantum Circuit Cryptanalysis Lab** powered by **Qiskit**, **Qiskit Aer**, and **FastAPI**.

## Features & Modules

1. **Symmetric Encryptor + Grover's Algorithm Quantum Brute-Force**
   - Implements a reversible Toffoli-cascade + CNOT-diffusion block cipher $E_k(P) = S_1(S_0(P) \oplus k)$ supporting configurable 3–8 bit keys in **CTR** and **ECB** modes, plus **Single-Byte XOR (8-bit hex/Base64)** and **Caesar / ROT-N** ciphers.
   - **Ciphertext-Only Grover Brute-Force (Paste Any Ciphertext)**: Paste any encrypted text (`QSPN1.` token, raw Q-SPN hex—even with unknown nonce for $\le 5$-bit keys—8-bit XOR hex/Base64, or Caesar text) with **zero plaintext required**. Grover's Qiskit circuit amplifies the working key in $O(\sqrt{N/M})$ iterations, reports the exact key that worked, decrypts the text, and ranks the top quantum-measured candidates.
   - **Post-Quantum / High-Bit Cipher Detection**: Automatically detects structured modern ciphertexts (`EOE1.` AES-256-GCM + PBKDF2, OpenSSL `Salted__`, Fernet `gAAAAA`, OpenPGP) and displays a classical vs. Grover quantum feasibility report instead of false positives.
   - **Known-Plaintext Reversible Oracle Mode**: Runs a $(2n+1)$-qubit Qiskit Grover circuit where the reversible Q-SPN cipher executes inside the quantum oracle $U_f$ with phase kickback and Bennett uncomputation.
   - Plots **Qiskit simulated vs. theoretical amplitude amplification** $\sin^2((2t+1)\theta)$ and key measurement histograms.

2. **BB84 Quantum Key Distribution (QKD) + OTP Encryption**
   - Simulates individual polarized photons across $Z$ ($|0\rangle, |1\rangle$) and $X$ ($|+\rangle, |-\rangle$) bases on `AerSimulator`.
   - Configurable **Eve intercept-resend eavesdropper** demonstrating quantum state collapse, QBER spikes (~25% at 100% interception), automatic channel abort, photon-by-photon telemetry, and quantum-key OTP encryption/decryption.

3. **Quantum One-Time Pad (QOTP)**
   - Encrypts arbitrary single-qubit quantum states via Pauli gates $X^a Z^b |\psi\rangle$ and decrypts via $Z^{b'} X^{a'}$.
   - Renders **3 synchronized 3D Bloch spheres** (Original → Encrypted → Decrypted), computes exact state fidelity, and verifies information-theoretic secrecy via the ensemble density matrix $\rho_{\text{avg}} = I/2$ (von Neumann entropy = 1.0 bit).
   - Includes a **Multi-Qubit Text QOTP** mode with alternating $Z/X$ basis encoding so both Pauli-$X$ and Pauli-$Z$ keys are physically required.

4. **Small-Key RSA + Shor's Algorithm Quantum Factoring**
   - Generates small-key RSA keypairs ($N = p \cdot q \le 247$), encrypts/decrypts UTF-8 text blocks, and produces copyable `RSA1.` public ciphertext tokens.
   - Executes a Qiskit **Quantum Phase Estimation (QPE)** circuit with controlled modular-multiplication unitaries $c\text{-}U^{2^k}$ and an explicit **Inverse QFT**, extracts multiplicative order $r$ via continued fractions, recovers prime factors $(p, q)$ and private key $d$, and auto-decrypts intercepted RSA ciphertext.

5. **Interactive Quantum Circuit Inspector**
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
