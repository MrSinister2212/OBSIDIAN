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
