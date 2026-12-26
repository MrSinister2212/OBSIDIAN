# Future Update Log — OBSIDIAN Roadmap

Planned upcoming upgrades for **OBSIDIAN Quantum Cryptography & Cryptanalysis Lab**.

---

## Upgrade #2 — Real AES-256-GCM (`EOE1.`) Grover Wordlist / PIN Cracker
- Crack real **AES-256-GCM (`EOE1.`)** ciphertexts encrypted with human-chosen passphrases, dictionary words, or numeric PINs (e.g., 4-digit PINs `0000`–`9999` or custom/built-in wordlists of size $N = 2^k$).
- Run a Qiskit Grover quantum oracle over the candidate passphrase/PIN space ($O(\sqrt{N})$ queries) to recover the working passphrase and decrypt real authenticated AES-GCM ciphertexts.

---

## Upgrade #3 — Iterative QPE (IQPE) Shor Factoring up to 16-Bit RSA ($N \le 65,535$)
- Replace standard $3n$-qubit Quantum Phase Estimation with **Beauregard / Kitaev Iterative Quantum Phase Estimation (IQPE)**, recycling a single counting qubit via mid-circuit measurement, reset, and classical phase-feedback rotations.
- Reduce qubit requirements from $3n$ down to $n + 1$, expanding live local Qiskit Shor factoring from 8-bit ($N \le 247$) up to **16-bit RSA moduli ($N \le 65,535$)**.

---

## Upgrade #4 — Production Quantum-Safe AES-256-GCM Encryptor / Decryptor Mode
- Add a real production-grade **Quantum-Safe AES-256-GCM** encryption & decryption module alongside the breakable research ciphers.
- Support quantum-random / BB84-derived 256-bit keys and PBKDF2-SHA256 passphrase derivation so OBSIDIAN serves both as a real quantum-resistant encryption tool and a quantum cryptanalysis lab.

---

## Upgrade #5 — QNN Cipher Classifier & Multi-Layer Quantum Cracker (Tab 5)

### 1. Real Qiskit Parameterized Quantum Circuit (6-Qubit QNN)
- **Feature Map**: Encodes normalized cryptographic statistics (**Shannon entropy**, **Friedman Index of Coincidence**, **printable ratio**, **hex/Base64 structure**, **byte periodicity**, and **bigram naturalness**) into qubit rotations (`RY` + entangling `CZ`).
- **Trainable Variational Ansatz**: Multi-layer `RY(θ)` + `RZ(θ)` + `CNOT` ring circuits trained with SciPy optimization on hundreds of generated examples across **7 classes**:
  1. `Plaintext`
  2. `Caesar`
  3. `Vigenère`
  4. `Single-Byte XOR`
  5. `Repeating-Key XOR`
  6. `Base64 / Hex Encoding`
  7. `Q-SPN / High-Entropy Block`
- **Live Training & Visualization**: Pre-trained weights bundled + **Live Retrain** button in the UI displaying the training loss curve, validation accuracy, per-class confusion matrix, the actual QNN circuit SVG with learned rotation angles (e.g., `RY(1.42)`, `RZ(-0.87)`), and OpenQASM export.

### 2. Multi-Layer Encryption Stack Builder
- Stack any **2–4 encryption/encoding layers** in custom order (e.g., `Caesar → Vigenère → Single-Byte XOR → Base64`, or `Q-SPN → XOR → Base64`) to generate authentic multi-layered ciphertexts for testing and demonstrations.

### 3. Recursive QNN + Grover Onion Peeler
- Paste any multi-layered ciphertext → **QNN** identifies the outer layer → **Grover** recovers that layer's key (using **QNN-aware intermediate scoring** so XOR over Vigenère/Base64 still succeeds!) → output is fed back into the **QNN** → repeats automatically until the QNN classifies the result as **Plaintext**.
- Displays a step-by-step peeled-layer timeline with each layer's QNN confidence score, intermediate output, and the full recovered multi-layer key chain.
