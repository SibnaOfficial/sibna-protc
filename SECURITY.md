# Security Policy — Sibna Protocol v3.0.2

> [!CAUTION]
> **Security Disclaimer**: Sibna is an experimental cryptographic implementation. It has not undergone formal 3rd-party review. Cryptographic software should not be deployed in critical production environments without independent validation.

---

## Project Maturity: Security-Hardened Research Prototype

> [!IMPORTANT]
> Sibna v3.0.2 is an experimental research prototype. An internal security
> audit and repair pass was completed on 2026-12-29 — see
> [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md) for findings,
> fixes, verification results, and explicitly documented residual gaps.
> A formal independent third-party audit has not been performed.

---

## 1. Adversarial Model (Dolev-Yao)

The Sibna Protocol is analyzed against a **Dolev-Yao** adversary $\mathcal{A}$ with the following capabilities:
- **Network Access**: $\mathcal{A}$ can read, intercept, and inject any message on the relay or P2P transport layers.
- **Session Compromise**: A compromise of $\mathcal{A}$'s session-specific ephemeral state does not impact the confidentiality of previous or future sessions (**Forward Secrecy / Break-in Recovery**).
- **Hardness**: We assume $\mathcal{A}$ cannot solve the **Computational Diffie-Hellman (CDH)** or **Module-LWE** problems in polynomial time.

## 2. Technical Mitigations & Engineering Status

| Security Property | Engineering Mechanism | Status |
|-------------------|-----------------------|--------|
| **Confidentiality** | ChaCha20-Poly1305 AEAD | Implemented |
| **Quantum Safety** | ML-KEM-768 Hybrid (Rust: `pqc` default ON; Python: opt-in `use_pq`, `require_pq` rejects downgrade) | Implemented (opt-in in Python) |
| **Handshake Safety** | Bundle signatures (SPK + whole-bundle + device + PQ) and expiry verified before DH; optional identity pinning | Implemented (see spec §2.3) |
| **Forward Secrecy** | HMAC-SHA256 Ratchets | Implemented |
| **Side-Channel Stability** | `subtle` Constant-Time Primitives | Internal Evaluation Ongoing |
| **Memory Hygiene** | `Zeroize` & Memory Pinning | Implemented |
| **Traffic Analysis** | Noise-Prefix Padding (up to 64KB) — primitive implemented; sessions do not apply padding by default | Partial |
| **Identity Anchoring** | Out-of-band safety-number verification + optional identity pinning (`expected_identity_key`); TOFU until verified | Partial (opt-in pinning) |
| **Relay Auth** | Ed25519 challenge-response (domain-separated), HMAC-only challenge storage, fail-closed JWT secret | Implemented |
| **Replay Protection** | Server dedup after signature verification (scoped sender:recipient:message) + ratchet sequence tracking/group transactional decrypt | Implemented |

---

## 3. Non-Guarantees & Known Limitations

Sibna v3.0.2 is an experimental research prototype. It does **not** provide guarantees against:
1.  **Hardware Side-Channels**: Resistance is software-layer only. Differential Power Analysis (DPA) is outside the design scope.
2.  **Compromised Shared Infrastructure**: Micro-architectural attacks (e.g., Spectre) in virtualized cloud environments may impact timing stability.
3.  **Root/Kernel Compromise**: A compromised host environment can bypass physical memory pinning and secure storage.

---

## 4. Formal Mitigation Strategies

### 4.1 Traffic Analysis (Passive Observer)
- **Strategy:** Fixed-block padding with random noise prefixes and an internal encrypted length field (padding module implemented in both implementations).
- **Observed Behavior:** Padding, when applied by the caller, decouples ciphertext length from plaintext size up to the configured block boundary (1KB - 64KB). Note: `Session.encrypt` does not pad by default, so message sizes leak unless the application pads explicitly. Packet timing and endpoints remain visible.

### 4.2 Handshake Role Assignment
- **Strategy:** Roles are explicit in the session APIs (`initiate_as_initiator` / `initiate_as_responder`). The Rust core additionally offers a deterministic lexicographic role helper (`HandshakeRole::determine`); the Python SDK does not use it.

### 4.3 Identity Impersonation (MITM)
- **Strategy:** Bundle signatures verified before DH (SPK + whole-bundle + device + PQ) plus out-of-band identity pinning / safety-number comparison.
- **Observed Behavior:** Handshake aborts on an invalid bundle signature, an expired bundle, or a pinned-identity mismatch when pinning is supplied (`expected_identity_key`). Without pinning, first use is TOFU: a fully self-signed attacker bundle would be accepted until the user compares safety numbers.

---

## Vulnerability Disclosure

**Do not open public issues for security vulnerabilities.**  
Please report security concerns privately to:  
`contact.sibna.dev`
