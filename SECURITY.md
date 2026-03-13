# Security Analysis

---

## Threat Model

This analysis assumes a network-level attacker who can:

- Observe all traffic between MCC and drones
- Capture and replay previously observed messages
- Modify messages in transit (man-in-the-middle)
- Attempt connections using fabricated or unknown identities

The attacker does not have access to the private keys of legitimate parties. The MCC is assumed to be a trusted root of trust that generates and distributes cryptographic parameters.

---

## Freshness Guarantees

### Timestamps

Every protocol message includes a timestamp validated within a 300-second tolerance window:

| Phase    | Timestamp                       | Validated By   |
| -------- | ------------------------------- | -------------- |
| Phase 0  | TS_0 (parameter initialization) | Drone          |
| Phase 1A | TS_i (drone authentication)     | MCC            |
| Phase 1B | TS_MCC (MCC response)           | Drone          |
| Phase 2  | TS_final (session confirmation) | MCC (via HMAC) |

Timestamps are included in signed data, making them tamper-proof. Messages with timestamps outside the tolerance window are rejected.

### Nonces

256-bit random nonces are generated using `secrets.token_bytes(32)`:

- Phase 1A: Drone generates RN_i
- Phase 1B: MCC generates RN_MCC

Both nonces are incorporated into the session key derivation, binding the session to specific random values chosen independently by each party. With 2^256 possible values, collision probability is negligible.

### Replay Attack Detection

If an attacker captures a valid Phase 1A message and replays it after the tolerance window, MCC rejects it because the timestamp difference exceeds 300 seconds. Even within the tolerance window, the session key derivation depends on the MCC's fresh nonce (RN_MCC), which differs for each connection attempt.

---

## Mutual Authentication

### Drone → MCC (Phase 1A)

The drone proves its identity by:

1. Signing the message (TS_i || RN_i || ID_Di || ciphertext) with its private key
2. Encrypting the shared secret K with MCC's public key

MCC verifies the signature using the drone's registered public key from its authorized drone registry. If the drone ID is not in the registry, or if the signature does not verify, MCC rejects the connection.

### MCC → Drone (Phase 1B)

MCC proves its identity by:

1. Decrypting K from Phase 1A (only MCC possesses the private key to do this)
2. Re-encrypting K with the drone's public key
3. Signing the response (TS_MCC || RN_MCC || ID_MCC || ciphertext) with MCC's private key

The drone verifies MCC's signature and confirms that the decrypted K matches the value it originally sent.

### Outcome

Both parties prove possession of their respective private keys through digital signatures. The shared secret K serves as a challenge-response element: only the legitimate MCC can decrypt K from Phase 1A, and only the legitimate drone can decrypt K from Phase 1B and verify it matches the original.

---

## Session Key Security

The session key is derived as:

```
SK = SHA-256(K || TS_i || TS_MCC || RN_i || RN_MCC)
```

This binds the session key to:

- **K**: The shared secret, known only to the two authenticated parties
- **TS_i, TS_MCC**: Timestamps from both sides, providing freshness
- **RN_i, RN_MCC**: Nonces from both sides, providing uniqueness

Each session produces a distinct session key because it depends on freshly generated nonces and timestamps. The session key is never transmitted; both parties derive it independently from the same inputs.

Session key confirmation uses HMAC-SHA256: the drone sends HMAC_SK(ID_Di || TS_final), and MCC verifies it by recomputing the HMAC with its independently derived SK. A mismatch indicates a protocol failure or attack, and MCC blocks the drone ID.

---

## Group Key Security

The group key is derived as:

```
GK = SHA-256(SK_D1 || SK_D2 || ... || SK_Dn || KR_MCC)
```

where SK_Di are the session keys of all authenticated drones and KR_MCC is MCC's private key.

Properties:

- The group key depends on all active session keys. If any drone's session key changes (e.g., re-authentication), the group key changes.
- Including MCC's private key ensures that only MCC can derive the correct group key.
- The group key is distributed to each drone individually, encrypted with that drone's session key using AES-256-CBC, and authenticated with HMAC-SHA256.

Broadcast commands are encrypted under the group key using AES-256-CBC and authenticated with HMAC-SHA256 keyed by the group key.

---

## Integrity and Authenticity

### Digital Signatures (Phases 0, 1A, 1B)

ElGamal digital signatures authenticate parameter initialization and mutual authentication messages. The signed data includes all protocol fields, preventing selective modification.

### HMAC-SHA256 (Phases 2, 3)

After session key establishment, message integrity and authenticity are provided by HMAC-SHA256:

- Phase 2: Session key confirmation (HMAC over drone ID and timestamp)
- Phase 3: Group key distribution (HMAC over opcode, IV, and ciphertext, keyed with session key)
- Phase 3: Broadcast commands (HMAC over opcode, IV, and ciphertext, keyed with group key)

HMAC verification uses constant-time comparison (`hmac.compare_digest`) to prevent timing side-channel attacks.

---

## Forward Secrecy

The ElGamal encryption of K in Phases 1A and 1B uses an ephemeral random value k, which is discarded after encryption. This provides a degree of forward secrecy: if a long-term private key is compromised after a session ends, the attacker cannot recover K from the observed ciphertext without knowing the specific ephemeral k used during that session.

However, this is not equivalent to Diffie-Hellman ephemeral key exchange. The long-term key is used directly for decryption. If the long-term private key is compromised and the attacker has recorded ciphertexts, the attacker can decrypt K from Phase 1A. The protocol does not implement a full ephemeral key exchange mechanism that would provide perfect forward secrecy in the standard sense.

---

## Attack Demonstrations

The file `attacks.py` implements three attack scenarios that demonstrate the protocol's resistance to common threats.

### 1. Replay Attack (Phase 1A)

**Method**: The attacker constructs a Phase 1A message with a timestamp set 400 seconds in the past (exceeding the 300-second tolerance) and sends it to MCC.

**Expected outcome**: MCC computes the timestamp difference, finds it exceeds `TIMESTAMP_TOLERANCE`, and rejects the message. The connection is not authenticated.

### 2. MITM Parameter Tampering (Phase 0)

**Method**: The attacker connects to MCC, receives Phase 0 parameters, and demonstrates that replacing the 2048-bit prime p with a weak 256-bit prime would be detected.

**Expected outcome**: Any modification to the parameters invalidates MCC's digital signature. The drone performs signature verification before trusting any received data. Additionally, the drone independently checks that the actual bit length of p matches the claimed security level SL, providing a secondary defense against downgrade attacks.

### 3. Unauthorized Drone Access

**Method**: A drone with an unknown ID (not in MCC's authorized registry) generates its own key pair and attempts to complete the authentication protocol.

**Expected outcome**: MCC does not possess a public key for the unknown drone ID. Without a registered public key, MCC cannot verify the drone's signature and rejects the connection.

---

## Limitations

### Clock Synchronization

The protocol requires reasonably synchronized clocks between MCC and drones (within ±5 minutes). Clock skew beyond the tolerance window causes authentication failure.

### Simulated PKI

The current implementation simulates a public key infrastructure by having MCC generate drone key pairs and write private keys to files. A production deployment would require a proper certificate authority and secure key distribution mechanism.

### Denial of Service

No rate limiting, connection throttling, or resource quotas are implemented. An attacker could exhaust MCC resources by flooding it with connection requests.

### Group Key Recomputation

The group key is recomputed from all active session keys each time a broadcast is issued. If a drone disconnects and reconnects, the group key will differ from the previous one only if the drone's session key changes.
