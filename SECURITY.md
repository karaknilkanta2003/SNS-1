# Security Analysis

## Team Information
**Team 28**
- Diganta Sen (2025201050)
- Surjit Mandal (2025201057)
- Nilkanta Karak (2025201031)

**Course**: CS5.470 - System and Network Security  
**Assignment**: Lab Assignment 1

---

## Protocol Overview

This document analyzes the security properties of our symmetric-key communication protocol and explains how the protocol is secure against different attack scenarios.

## Security Objectives

1. **Confidentiality**: Messages cannot be read by attackers
2. **Integrity**: Messages cannot be modified without detection
3. **Authenticity**: Messages come from legitimate parties
4. **Freshness**: Old messages cannot be replayed
5. **Ordering**: Messages cannot be reordered

## Cryptographic Primitives

### AES-128-CBC
- **Strength**: Industry standard block cipher
- **Key Size**: 128 bits (provides 2^128 security)
- **Mode**: CBC with random IVs ensures semantic security
- **IV Generation**: Fresh random IV per message prevents patterns

### HMAC-SHA256
- **Strength**: Provably secure MAC construction
- **Output Size**: 256 bits
- **Purpose**: Message authentication and integrity

### PKCS#7 Padding
- **Implementation**: Manual implementation as required
- **Validation**: Strict validation prevents padding oracle attacks

## Protocol Security Features

### 1. Encrypt-then-MAC Construction

**Design Choice**: Compute MAC over (Header || IV || Ciphertext)

**Security Benefits**:
- Prevents padding oracle attacks
- MAC verification before decryption
- No information leakage from decryption errors
- Provably secure construction

### 2. Round Number Tracking

**Mechanism**: Each message includes incrementing round number

**Protections**:
- **Replay Attack**: Old messages have wrong round number → rejected
- **Reordering Attack**: Out-of-order messages have wrong round number → rejected

**Limitation**: Requires reliable transport (no lost messages)

### 3. Key Evolution

**Mechanism**: Keys evolve after each successful message verification

**Formula**:
```
C2S_Enc_R+1 = H(C2S_Enc_R || Ciphertext_R)
C2S_Mac_R+1 = H(C2S_Mac_R || Nonce_R)
```

**Security Benefits**:
- **Forward Secrecy**: Compromising round R keys doesn't reveal round <R keys
- **Attack Isolation**: Failed messages don't evolve keys, maintaining sync

**Limitation**: 
- Not perfect forward secrecy (session key compromise reveals all)
- Backward security not provided

### 4. Direction Field

**Mechanism**: Each message explicitly marks direction (C2S or S2C)

**Protection**: Prevents reflection attacks where attacker sends client's message back to client

### 5. Strict FSM Enforcement

**Phases**: INIT → ACTIVE → TERMINATED

**Rules**:
- HELLO only in INIT phase
- DATA only in ACTIVE phase
- Any violation → immediate termination
- TERMINATED is permanent (no recovery)

**Security Benefit**: Prevents protocol confusion attacks

### 6. Fail-Secure Design

**Principle**: Any anomaly causes permanent session termination

**Violations that Terminate Session**:
- HMAC verification failure
- Round number mismatch
- Invalid opcode for phase
- Client ID mismatch
- Direction mismatch
- Decryption/padding errors

**Rationale**: Conservative approach prevents subtle attacks

## Attack Analysis

### Attack 1: Replay Attack

**Attack**: Resend old legitimate message

**Detection**: Round number mismatch
- Server expects round N
- Replayed message has round M < N
- Verification fails, session terminates

**Status**: ✓ BLOCKED

### Attack 2: Message Reordering

**Attack**: Send messages out of order

**Detection**: Round number mismatch
- Server expects exact round N
- Out-of-order message has round N±k
- Verification fails, session terminates

**Status**: ✓ BLOCKED

### Attack 3: HMAC Tampering

**Attack**: Modify ciphertext or header

**Detection**: HMAC verification failure
- Attacker modifies any bit
- HMAC computed over tampered data doesn't match
- Verification fails BEFORE decryption
- Session terminates

**Status**: ✓ BLOCKED

**Note**: MAC-before-decrypt prevents padding oracle

### Attack 4: Reflection Attack

**Attack**: Send server's message back to server (or client's message to client)

**Detection**: Direction field mismatch
- Server message has Direction=SERVER_TO_CLIENT
- When reflected back, Direction field is wrong
- Server expects Direction=CLIENT_TO_SERVER
- Verification fails, session terminates

**Status**: ✓ BLOCKED

### Attack 5: Key Desynchronization

**Attack**: Cause client and server keys to differ

**Detection**: Subsequent HMAC verification failures
- Keys evolve only on successful verification
- Failed messages don't evolve keys
- Attacker cannot force desync
- If attacker corrupts local keys, future messages fail HMAC

**Status**: ✓ BLOCKED

### Additional Attack Considerations

#### Man-in-the-Middle (MITM)
**Limitation**: Pre-shared keys assumed distributed securely
- If attacker knows master key, full compromise
- No key exchange protocol
- No authentication of key holder

**Status**: ⚠ REQUIRES SECURE KEY DISTRIBUTION

#### Denial of Service
**Vulnerability**: Attacker can cause session termination
- Send any invalid message → session terminates
- No error recovery mechanism

**Status**: ⚠ NO DoS PROTECTION (by design)

## Security Properties Summary

| Property | Mechanism | Security Level |
|----------|-----------|----------------|
| Confidentiality | AES-128-CBC | ✓ Strong (2^128) |
| Integrity | HMAC-SHA256 | ✓ Strong (2^256) |
| Authenticity | HMAC with PSK | ✓ Strong |
| Replay Protection | Round Numbers | ✓ Complete |
| Reordering Protection | Round Numbers | ✓ Complete |
| Reflection Protection | Direction Field | ✓ Complete |
| Forward Secrecy | Key Evolution | ~ Limited |
| Padding Oracle Protection | MAC-before-decrypt | ✓ Complete |
| DoS Resistance | None | ✗ Vulnerable |

## Implementation Security

### Timing-Safe Comparisons
- HMAC verification uses constant-time comparison
- Prevents timing attacks

### Random Number Generation
- Uses OS-level secure RNG (`os.urandom`)
- IVs are cryptographically random

### Key Derivation
- SHA-256 used for key derivation
- Collision resistance prevents key cycle attacks

## Limitations and Assumptions

### Assumptions
1. **Pre-shared Keys**: Securely distributed out-of-band
2. **Reliable Transport**: No message loss (TCP)
3. **Trusted Endpoints**: Client and server implementations not compromised
4. **Secure Key Storage**: Master keys stored securely

### Limitations
1. **No Key Exchange**: Requires pre-shared keys
2. **No Perfect Forward Secrecy**: Session key compromise affects all messages
3. **No Error Recovery**: Any error terminates session permanently
4. **Symmetric Only**: No public-key authentication
5. **DoS Vulnerable**: Attacker can force termination

## Recommended Improvements

### Short-term
1. Add session rekeying after N rounds
2. Implement heartbeat/keepalive mechanism
3. Add optional error recovery for specific failure modes

### Long-term
1. Implement Diffie-Hellman key exchange
2. Use AEAD cipher (AES-GCM) instead of CBC + HMAC
3. Add perfect forward secrecy with ephemeral keys
4. Implement certificate-based authentication
5. Add rate limiting for DoS protection

## Compliance

### Academic Requirements
- ✓ Manual PKCS#7 padding (no automatic padding)
- ✓ Stateful protocol with FSM
- ✓ Key evolution (ratcheting)
- ✓ All 4 mandatory attacks detected and blocked
- ✓ Multi-client server with aggregation
- ✓ Cryptographic libraries used only for primitives

### Security Best Practices
- ✓ Encrypt-then-MAC construction
- ✓ MAC verification before decryption
- ✓ Random IVs per message
- ✓ Constant-time MAC comparison
- ✓ Fail-secure design
- ✓ Clear separation of concerns

## Conclusion

The protocol successfully achieves its security objectives within the defined threat model:

**Strengths**:
- Strong cryptographic primitives (AES-128, HMAC-SHA256)
- Secure construction (Encrypt-then-MAC)
- Comprehensive attack detection (replay, reorder, tampering, reflection, desync)
- Clean implementation with separation of concerns

**Trade-offs**:
- Requires pre-shared keys (acceptable for assignment scope)
- No error recovery (fail-secure design choice)
- Limited forward secrecy (acceptable without key exchange)

The protocol is suitable for the specified use case (secure multi-client communication in hostile network with pre-shared keys) and successfully demonstrates all required security properties.

---

**Team 28** - CS5.470 Assignment 1  
Diganta Sen, Surjit Mandal, Nilkanta Karak  
IIIT Hyderabad
