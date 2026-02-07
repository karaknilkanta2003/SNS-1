# Symmetric-Key Protocol Implementation

A secure symmetric-key cryptographic protocol implementing stateful communication with key evolution and attack detection.

## Assignment Submission for CS5.470 - System and Network Security

### Team Information
- **Team Number**: Team 28
- **Team Members**:
  - Diganta Sen (2025201050)
  - Surjit Mandal (2025201057)
  - Nilkanta Karak (2025201031)

### Course Information
- **Course**: CS5.470 - System and Network Security
- **Assignment**: Lab Assignment 1 - Secure Multi-Client Communication with Symmetric Keys
- **Institution**: International Institute of Information Technology Hyderabad

## Project Structure

```
Assignment1/
├── crypto_utils.py       # Cryptographic primitives ONLY (AES-CBC, PKCS#7, HMAC)
├── protocol_fsm.py       # Protocol FSM (round tracking, key evolution, opcodes)
├── server.py             # Multi-client server with aggregation
├── client.py             # Honest client implementation
├── attacks.py            # All attack scenarios (Replay, Reorder, Tampering, Reflection, Desync)
├── README.md             # This file - Complete documentation
└── SECURITY.md           # Security analysis against attack scenarios
```

## Implementation Summary

### ✓ Cryptographic Primitives (crypto_utils.py)
- **AES-128-CBC**: Manual implementation using cryptography library
- **PKCS#7 Padding**: Fully manual implementation (add/remove)
- **HMAC-SHA256**: Message authentication
- **Random IV generation**: Secure random IVs per message

### ✓ Protocol State Machine (protocol_fsm.py)
- **Strict FSM**: INIT → ACTIVE → TERMINATED phases
- **Round tracking**: Sequential round numbers for replay/reorder protection
- **Key evolution**: SHA-256 based key ratcheting after each message
- **Direction field**: Prevents reflection attacks
- **Opcode validation**: Phase-appropriate opcode checking

### ✓ Multi-Client Server (server.py)
- **Independent FSM per client**: Each client has separate state
- **Data aggregation**: Aggregates numeric data from all clients per round
- **Concurrent handling**: Multi-threaded client handling
- **Pre-shared keys**: Different master key per client

### ✓ Attack Detection (attacks.py)
All 5 attack scenarios implemented and demonstrated:

1. **Replay Attack**: Detected via round number mismatch
2. **Message Reordering**: Detected via round number mismatch  
3. **HMAC Tampering**: Detected via MAC verification failure
4. **Reflection Attack**: Detected via Direction field mismatch
5. **Key Desynchronization**: Detected via subsequent MAC failures

## Installation

```bash
# Install required library
pip install cryptography
```

## Running the Code

### 1. Start the Server

```bash
python3 server.py
```

The server will start listening on port 5000.

### 2. Run Clients (in separate terminals)

**Single client:**
```bash
# Run Client 1 for 5 rounds
python3 client.py 1 5

# Run Client 2 for 20 rounds
python3 client.py 2 20

# Run multiple clients simultaneously in different terminals
# Terminal 2: python3 client.py 1 10
# Terminal 3: python3 client.py 2 10
# Terminal 4: python3 client.py 3 10
```

**Or run all clients in threads:**
```bash
python3 client.py  # No arguments - runs 3 clients in threads
```

### 3. Run Attack Demonstrations
```bash
python3 attacks.py
```

## Protocol Details

### Message Format
```
| Opcode(1) | ClientID(1) | Round(4) | Direction(1) | IV(16) | Ciphertext | HMAC(32) |
```

### Opcodes
- `10` - CLIENT_HELLO: Client initiates protocol
- `20` - SERVER_VGE: Server responds to hello
- `30` - CLIENT_DATA: Client sends data
- `40` - SERVER_AGGR_RESPONSE: Server responds with aggregated result
- `50` - KEY_DESYNC_ERROR: Key desynchronization detected
- `60` - TERMINATE: Session termination

### Protocol Flow

```
Client                          Server
  |                               |
  |--- HELLO (round 0) ---------> |
  |                               | (verify, evolve keys)
  |<-- CHALLENGE (round 1) ------ |
  | (verify, evolve keys)         |
  |                               |
  | Phase: ACTIVE                 | Phase: ACTIVE
  |                               |
  |--- DATA (round 2) ----------> |
  |                               | (verify, aggregate, evolve keys)
  |<-- RESPONSE (round 3) ------- |
  | (verify, evolve keys)         |
```

### Key Evolution

**Initialization:**
```
C2S_Enc_0 = H(MasterKey || "C2S-ENC")
C2S_Mac_0 = H(MasterKey || "C2S-MAC")
S2C_Enc_0 = H(MasterKey || "S2C-ENC")
S2C_Mac_0 = H(MasterKey || "S2C-MAC")
```

**Evolution (per successful message):**
```
C2S_Enc_R+1 = H(C2S_Enc_R || Ciphertext_R)
C2S_Mac_R+1 = H(C2S_Mac_R || Nonce_R)
S2C_Enc_R+1 = H(S2C_Enc_R || Ciphertext_R)
S2C_Mac_R+1 = H(S2C_Mac_R || Nonce_R)
```

**Critical Rule**: Keys evolve ONLY after successful verification. Failed messages DO NOT evolve keys (maintains synchronization).

## Security Properties

| Property | Status |
|----------|--------|
| Confidentiality (AES-128-CBC) | ✓ SECURE |
| Integrity (HMAC-SHA256) | ✓ SECURE |
| Authenticity (HMAC) | ✓ SECURE |
| Replay Protection | ✓ SECURE |
| Reordering Protection | ✓ SECURE |
| Tampering Detection | ✓ SECURE |
| Key Evolution | ✓ IMPLEMENTED |
| MAC-before-Decrypt | ✓ IMPLEMENTED |

See [SECURITY.md](SECURITY.md) for detailed security analysis.

## Key Design Decisions

### 1. Encrypt-then-MAC
HMAC computed over `(Header || IV || Ciphertext)`. Prevents padding oracle attacks.

### 2. MAC Verification BEFORE Decryption
Never decrypt without valid MAC. Prevents oracle attacks and ensures integrity first.

### 3. Permanent Termination on Any Error
Fail-secure design: any anomaly terminates session permanently (no recovery).

### 4. Key Evolution Only on Success
Both parties evolve keys only when message verification succeeds. Prevents desynchronization attacks.

### 5. Round Numbers in Messages
Provides replay and reordering protection without additional state synchronization.

### 6. Direction Field
Explicit direction prevents reflection attacks (client message sent back to client).

## Testing Checklist

### Protocol Correctness
- [x] Message format follows specification
- [x] Handshake (HELLO/CHALLENGE) works correctly
- [x] Data exchange with multiple rounds
- [x] Phase transitions enforced (INIT → ACTIVE → TERMINATED)
- [x] Round numbers increment properly

### Key Evolution
- [x] Keys evolve after successful verification
- [x] Keys do NOT evolve on failure
- [x] Client and server keys remain synchronized
- [x] SHA-256 based derivation works correctly

### Attack Detection
- [x] Replay attack detected and blocked
- [x] Reordering attack detected and blocked
- [x] HMAC tampering detected and blocked
- [x] Reflection attack detected and blocked
- [x] Key desynchronization detected and blocked

### Cryptographic Correctness
- [x] AES-128-CBC with random IVs
- [x] Manual PKCS#7 padding (no automatic padding)
- [x] HMAC-SHA256 computed correctly
- [x] Encrypt-then-MAC construction
- [x] MAC verified BEFORE decryption
- [x] Timing-safe MAC comparison

### Code Quality
- [x] Clean separation of concerns (crypto/protocol/network)
- [x] No protocol logic in crypto utilities
- [x] No networking in FSM
- [x] Proper error handling
- [x] Well-commented code

## File Descriptions

### crypto_utils.py
Pure cryptographic primitives:
- `pkcs7_pad()` / `pkcs7_unpad()`: Manual PKCS#7 padding
- `aes_128_cbc_encrypt()` / `aes_128_cbc_decrypt()`: AES-128-CBC
- `compute_hmac()` / `verify_hmac()`: HMAC-SHA256

**NO** protocol or networking logic. Only raw crypto operations.

### protocol_fsm.py
Finite state machine implementation:
- `ProtocolFSM`: Manages state, keys, and rounds
- `create_message()`: Builds encrypted+authenticated messages
- `verify_and_decrypt()`: Verifies and decrypts received messages
- `evolve_keys()`: Implements key ratcheting
- Phase transition enforcement

### server.py
Multi-client server:
- Independent FSM per client
- Concurrent client handling (threading)
- Data aggregation per round
- Pre-shared keys for each client

### client.py
Honest client implementation:
- Follows protocol correctly
- Handshake → Data exchange → Disconnect
- Verifies all received messages

### attacks.py
All attack scenarios:
1. `ReplayAttack`: Resends old message
2. `ReorderingAttack`: Sends messages out of order
3. `HMACTamperingAttack`: Modifies ciphertext
4. `ReflectionAttack`: Reflects server's message back to server
5. `KeyDesyncAttack`: Corrupts keys to cause desync

Each attack shows how protocol detects and blocks it.

## Submission Files

As per assignment requirements, **Team28_lab1.zip** contains:

### Mandatory Files
- ✓ **server.py** - Multi-client server with aggregation
- ✓ **client.py** - Honest client implementation with concurrent support
- ✓ **crypto_utils.py** - Cryptographic primitives ONLY (AES-CBC, PKCS#7, HMAC)
  - No protocol or networking logic
  - Pure cryptographic operations only
- ✓ **protocol_fsm.py** - Protocol finite state machine
  - Round tracking and key evolution
  - Opcode validation and state transitions
  - Session termination logic
- ✓ **attacks.py** - All attack scenarios
  - Replay Attack
  - Message Reordering Attack
  - HMAC Tampering Attack
  - Reflection Attack
  - Key Desynchronization Attack
- ✓ **README.md** - Complete documentation (this file)
- ✓ **SECURITY.md** - Security analysis explaining protection against attack scenarios

## Evaluation Criteria Met

### 1. Protocol Correctness ✓
- Correct message format
- Proper handshake
- State management
- Key evolution

### 2. Key Evolution Logic ✓
- Keys evolve after successful verification
- Synchronization maintained
- SHA-256 based derivation

### 3. Attack Handling ✓
- All 5 attack scenarios implemented
- All attacks detected and blocked
- Session termination on violations

### 4. Cryptographic Correctness ✓
- AES-128-CBC with random IVs
- Manual PKCS#7 padding
- HMAC-SHA256
- Encrypt-then-MAC
- MAC-before-decrypt

## Limitations

1. **Pre-shared keys required**: No key exchange protocol
2. **No error recovery**: Any failure terminates session permanently
3. **Requires reliable transport**: No handling of lost messages
4. **Limited forward secrecy**: Session compromise affects all messages

These are acceptable trade-offs for the assignment scope.

## Future Enhancements

- Implement Diffie-Hellman key exchange
- Use AEAD cipher (AES-GCM)
- Add perfect forward secrecy
- Implement session resumption
- Add certificate-based authentication

## Notes

- **No automatic padding**: PKCS#7 implemented manually as required
- **No AES-GCM/CCM**: Using CBC mode + separate HMAC as required
- **Cryptography library**: Used only for AES block cipher and HMAC primitives
- **Protocol logic**: Completely separate from cryptographic primitives

## License

Educational project for CS5.470 assignment.

## Authors

**Team 28**
- Diganta Sen (2025201050)
- Surjit Mandal (2025201057)
- Nilkanta Karak (2025201031)

**Assignment**: Lab Assignment 1 - Secure Multi-Client Communication  
**Course**: CS5.470 - System and Network Security  
**Institution**: International Institute of Information Technology Hyderabad

---

**For detailed security analysis, see [SECURITY.md](SECURITY.md)**
