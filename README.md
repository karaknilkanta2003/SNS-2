# Secure UAV Command and Control System

**Institute**: International Institute of Information Technology, Hyderabad  
**Course**: CS8.403 — System and Network Security  
**Assignment**: Lab Assignment 2 — Asymmetric Keys and Digital Signatures

**Team Members**:
- SURJIT MANDAL (2025201057)
- NILKANTA KARAK (2025201031)
- DIGANTA SEN (2025201050)

---

## Objective

This project implements a secure distributed UAV Command-and-Control (C2) system in which a Mission Control Center (MCC) acts as the root of trust and authenticates multiple drones. The system uses a manually implemented ElGamal cryptosystem for encryption, decryption, digital signatures, and signature verification. No high-level cryptographic libraries are used for asymmetric operations.

The protocol achieves:
- Mutual authentication between MCC and each drone
- Per-session key establishment
- Group key derivation and secure broadcast to all authenticated drones

---

## Cryptographic Design Overview

All asymmetric cryptographic operations are implemented manually in `crypto_utils.py`:

| Primitive | Implementation |
|---|---|
| Modular exponentiation | Square-and-multiply algorithm (`mod_exp`) |
| Modular inverse | Extended Euclidean Algorithm (`mod_inverse`) |
| Primality testing | Miller-Rabin test, k=40 rounds (`is_prime`) |
| Prime generation | Random candidate generation with Miller-Rabin (`generate_large_prime`) |
| Safe prime generation | p = 2q + 1 form (`generate_safe_prime`) |
| Generator finding | Primitive root search (`find_generator`) |
| ElGamal key generation | y = g^x mod p (`elgamal_keygen`) |
| ElGamal encryption | c1 = g^k mod p, c2 = m·y^k mod p (`elgamal_encrypt`) |
| ElGamal decryption | m = c2·(c1^x)^{-1} mod p (`elgamal_decrypt`) |
| ElGamal signature | r = g^k mod p, s = (h − xr)k^{-1} mod (p−1) (`elgamal_sign`) |
| ElGamal verification | g^h ≡ y^r · r^s (mod p) (`elgamal_verify`) |

The default security level is SL = 2048 bits. A hardcoded minimum of 2048 is enforced on the drone side to prevent downgrade attacks.

---

## Protocol Phases

### Phase 0 — Parameter Initialization

MCC generates cryptographic parameters (p, g, public key y) and sends them to the connecting drone along with a timestamp, MCC identity string, and a digital signature over all fields.

The drone validates:
1. Signature authenticity (ElGamal verification)
2. Consistency: bit length of p ≈ claimed SL (±1 bit tolerance)
3. Minimum: SL ≥ 2048
4. Timestamp freshness (within 300-second window)

### Phase 1A — Drone Authentication Request

The drone generates a 256-bit random shared secret K, encrypts it with MCC's public key using ElGamal, generates a 256-bit nonce RN_i and timestamp TS_i, signs the message (TS_i || RN_i || ID || ciphertext), and sends the complete message to MCC.

MCC validates the timestamp, verifies the drone's signature using the drone's registered public key, and decrypts K.

### Phase 1B — MCC Authentication Response

MCC re-encrypts K with the drone's public key, generates its own nonce RN_MCC and timestamp TS_MCC, signs the response (TS_MCC || RN_MCC || ID_MCC || ciphertext), and sends it to the drone.

The drone verifies MCC's signature, decrypts the ciphertext, and confirms that the recovered K matches the original value sent in Phase 1A.

### Phase 2 — Session Key Confirmation

Both parties independently derive the session key:

```
SK = SHA-256(K || TS_i || TS_MCC || RN_i || RN_MCC)
```

The drone sends an HMAC-SHA256 tag over (ID_Di || TS_final) keyed with SK. MCC recomputes the HMAC and verifies. On match, MCC registers the drone in its fleet registry and responds with OPCODE 50 (SUCCESS). On failure, MCC responds with OPCODE 60 (ERR_MISMATCH) and blocks the drone ID.

### Phase 3 — Group Key Distribution and Broadcast

When the operator issues a broadcast command, MCC derives a group key:

```
GK = SHA-256(SK_D1 || SK_D2 || ... || SK_Dn || KR_MCC)
```

where KR_MCC is MCC's private key. The group key is encrypted per-drone using AES-256-CBC under each drone's session key, accompanied by an HMAC-SHA256 tag. The broadcast command is then encrypted with the group key using AES-256-CBC with an HMAC-SHA256 tag.

---

## MCC Architecture and Interface

The MCC server uses a multi-threaded architecture:
- A listener thread accepts incoming TCP connections.
- Each drone connection is handled in a dedicated worker thread (Phases 0–2).
- A thread-safe fleet registry stores drone ID, socket, session key, authentication timestamp, and address for each authenticated drone.

### CLI Commands

After starting, MCC presents an interactive command-line interface:

| Command | Description |
|---|---|
| `list` | Display all authenticated drones with ID, address, and authentication time |
| `broadcast <command>` | Derive group key and send encrypted command to all drones |
| `shutdown` | Send OPCODE 90 to all drones, close connections, and exit |

---

## Protocol Opcodes

| Opcode | Name | Direction | Purpose |
|--------|------|-----------|---------|
| 10 | PARAM_INIT | MCC → Drone | Phase 0: Signed cryptographic parameters |
| 20 | AUTH_REQ | Drone → MCC | Phase 1A: Encrypted K + signature |
| 30 | AUTH_RES | MCC → Drone | Phase 1B: Re-encrypted K + signature |
| 40 | SK_CONFIRM | Drone → MCC | Phase 2: HMAC confirmation of session key |
| 50 | SUCCESS | MCC → Drone | Phase 2: Authentication successful |
| 60 | ERR_MISMATCH | MCC → Drone | Phase 2: HMAC verification failed |
| 70 | GROUP_KEY | MCC → Drone | Phase 3: AES-encrypted group key + HMAC |
| 80 | GROUP_CMD | MCC → Drone | Phase 3: AES-encrypted broadcast command + HMAC |
| 90 | SHUTDOWN | MCC → Drone | Graceful connection termination |

---

## File Structure

| File | Description |
|------|-------------|
| `crypto_utils.py` | Manual ElGamal implementation (keygen, encrypt, decrypt, sign, verify), modular arithmetic primitives, Miller-Rabin primality testing, SHA-256 hashing, HMAC-SHA256, AES-256-CBC (Phase 3 only), session key and group key derivation |
| `mcc.py` | MCC server: parameter generation, multi-threaded drone handling (Phases 0–2), fleet registry, group key distribution (Phase 3), CLI interface |
| `drone.py` | Drone client: parameter validation, mutual authentication (Phases 0–2), session key confirmation, group key reception and command decryption (Phase 3) |
| `attacks.py` | Three attack demonstrations: replay attack, MITM parameter tampering, unauthorized drone access |
| `SECURITY.md` | Security analysis: threat model, freshness guarantees, mutual authentication, session/group key security, attack resistance |
| `README.md` | This file |

---

## How to Run

### Prerequisites

- Python 3.8 or later
- `cryptography` library (used only for AES-256-CBC in Phase 3)

```bash
pip install cryptography
```

### Execution

**Terminal 1 — Start MCC Server**

```bash
python mcc.py
```

MCC will generate a 2048-bit prime, find a generator, generate key pairs for itself and three drones (DRONE-001, DRONE-002, DRONE-003), and begin listening on `127.0.0.1:9999`. Drone private key files are written to the working directory.

**Terminal 2 — Start Drone 1**

```bash
python drone.py DRONE-001
```

**Terminal 3 — Start Drone 2**

```bash
python drone.py DRONE-002
```

**Terminal 4 — Start Drone 3**

```bash
python drone.py DRONE-003
```

Each drone loads its private key from the file generated by MCC, connects, completes Phases 0–2, and waits for Phase 3 broadcasts. Additional drones can be started similarly with their respective IDs.

**Terminal 1 — MCC CLI (after drones authenticate)**

```
MCC> list
MCC> broadcast RETURN_TO_BASE
MCC> shutdown
```

### Attack Demonstrations

```bash
python attacks.py
```

This script runs three attack scenarios. For live network demonstrations, start MCC in a separate terminal first.

---

## Performance

Modular exponentiation with 2048-bit operands was measured during testing using the `benchmark_modexp` function in `crypto_utils.py`. On the test system, operations averaged approximately 30 ms, with individual timings ranging from 30–32 ms. Prime generation at startup completed in approximately 29 seconds for a 2048-bit prime. All measurements are hardware-dependent and may vary significantly across different systems.

---

## Compliance Statement

This implementation adheres to the following assignment constraints:

- **Manual cryptographic implementation**: Modular exponentiation, modular inverse, ElGamal key generation, ElGamal encryption/decryption, and ElGamal signature/verification are all implemented from scratch without using any built-in or third-party asymmetric cryptography functions. Python's built-in `pow(base, exp, mod)` is not used.
- **Allowed libraries**: `hashlib` (SHA-256), `hmac` (HMAC-SHA256), `secrets` / `os.urandom` (random number generation), `cryptography.hazmat` (AES-256-CBC only, restricted to Phase 3).
- **Forbidden libraries**: No use of OpenSSL wrappers, `Crypto.PublicKey.ElGamal`, `cryptography.hazmat.primitives.asymmetric`, `ssl`, `paramiko`, or any other pre-built asymmetric cryptography module.
