"""
Protocol Finite State Machine
Handles protocol state, key evolution, round tracking, and message validation
NO networking or cryptographic primitive implementation here
"""

import struct
import hashlib
from enum import Enum
from crypto_utils import *


class ProtocolPhase(Enum):
    """Protocol phases"""
    INIT = 0
    ACTIVE = 1
    TERMINATED = 2


class Direction(Enum):
    """Message direction to prevent reflection attacks"""
    CLIENT_TO_SERVER = 0
    SERVER_TO_CLIENT = 1


class Opcode(Enum):
    """Protocol opcodes"""
    CLIENT_HELLO = 10
    SERVER_CHALLENGE = 20
    CLIENT_DATA = 30
    SERVER_AGGR_RESPONSE = 40
    KEY_DESYNC_ERROR = 50
    TERMINATE = 60


class ProtocolFSM:
    """
    Finite State Machine for protocol state management
    Tracks:
    - Current protocol phase
    - Current round number
    - Current encryption and MAC keys for both directions
    """
    
    def __init__(self, master_key: bytes, client_id: int, is_server: bool = False):
        """
        Initialize protocol FSM
        
        Args:
            master_key: 16-byte pre-shared master key
            client_id: Client identifier (0-255)
            is_server: True if this is server-side FSM
        """
        self.master_key = master_key
        self.client_id = client_id
        self.is_server = is_server
        self.phase = ProtocolPhase.INIT
        self.round = 0
        
        # Initialize keys using master key
        self._initialize_keys()
    
    def _initialize_keys(self):
        """Initialize encryption and MAC keys from master key"""
        # Client -> Server keys
        self.c2s_enc_key = hashlib.sha256(
            self.master_key + b"C2S-ENC"
        ).digest()[:16]
        
        self.c2s_mac_key = hashlib.sha256(
            self.master_key + b"C2S-MAC"
        ).digest()
        
        # Server -> Client keys
        self.s2c_enc_key = hashlib.sha256(
            self.master_key + b"S2C-ENC"
        ).digest()[:16]
        
        self.s2c_mac_key = hashlib.sha256(
            self.master_key + b"S2C-MAC"
        ).digest()
    
    def evolve_keys(self, ciphertext: bytes, nonce: bytes, direction: Direction):
        """
        Evolve keys after successful message verification
        
        Args:
            ciphertext: The ciphertext from verified message
            nonce: The nonce/round info from verified message
            direction: Message direction
        """
        if direction == Direction.CLIENT_TO_SERVER:
            # Evolve C2S keys
            self.c2s_enc_key = hashlib.sha256(
                self.c2s_enc_key + ciphertext
            ).digest()[:16]
            
            self.c2s_mac_key = hashlib.sha256(
                self.c2s_mac_key + nonce
            ).digest()
        else:
            # Evolve S2C keys
            self.s2c_enc_key = hashlib.sha256(
                self.s2c_enc_key + ciphertext
            ).digest()[:16]
            
            self.s2c_mac_key = hashlib.sha256(
                self.s2c_mac_key + nonce
            ).digest()
    
    def create_message(self, opcode: Opcode, plaintext: bytes, direction: Direction) -> bytes:
        """
        Create encrypted and authenticated message
        
        Args:
            opcode: Message opcode
            plaintext: Plaintext payload
            direction: Message direction
        
        Returns:
            Complete message bytes
        """
        # Select keys based on direction
        if direction == Direction.CLIENT_TO_SERVER:
            enc_key = self.c2s_enc_key
            mac_key = self.c2s_mac_key
        else:
            enc_key = self.s2c_enc_key
            mac_key = self.s2c_mac_key
        
        # Pad plaintext
        padded_plaintext = pkcs7_pad(plaintext)
        
        # Encrypt
        iv, ciphertext = aes_128_cbc_encrypt(enc_key, padded_plaintext)
        
        # Build header
        header = struct.pack('!B B I B',
                            opcode.value,
                            self.client_id,
                            self.round,
                            direction.value)
        
        # Compute HMAC over (Header || IV || Ciphertext)
        mac_data = header + iv + ciphertext
        mac = compute_hmac(mac_key, mac_data)
        
        # Evolve keys and advance round AFTER creating message
        nonce = struct.pack('!I', self.round)
        self.evolve_keys(ciphertext, nonce, direction)
        self.round += 1
        
        # Return complete message
        return header + iv + ciphertext + mac
    
    def verify_and_decrypt(self, message: bytes, expected_direction: Direction) -> tuple[Opcode, bytes]:
        """
        Verify and decrypt received message
        CRITICAL: HMAC verification BEFORE decryption
        
        Args:
            message: Received message bytes
            expected_direction: Expected message direction
        
        Returns:
            Tuple of (opcode, plaintext)
        
        Raises:
            ValueError: On any validation failure (terminates session)
        """
        if self.phase == ProtocolPhase.TERMINATED:
            raise ValueError("Session already terminated")
        
        # Parse message
        if len(message) < 7 + 16 + 16 + 32:  # header + IV + min cipher + MAC
            raise ValueError("Message too short")
        
        # Extract components
        header = message[:7]
        opcode_val, client_id, round_num, direction_val = struct.unpack('!B B I B', header)
        
        iv = message[7:23]
        ciphertext = message[23:-32]
        received_mac = message[-32:]
        
        # Verify client ID
        if client_id != self.client_id:
            raise ValueError(f"Client ID mismatch: expected {self.client_id}, got {client_id}")
        
        # Verify direction
        if direction_val != expected_direction.value:
            raise ValueError("Direction mismatch (reflection attack?)")
        
        # Verify round number
        if round_num != self.round:
            raise ValueError(f"Round mismatch: expected {self.round}, got {round_num}")
        
        # Verify opcode is valid for current phase
        try:
            opcode = Opcode(opcode_val)
        except ValueError:
            raise ValueError(f"Invalid opcode: {opcode_val}")
        
        self._verify_opcode_for_phase(opcode)
        
        # Select keys based on direction
        if expected_direction == Direction.CLIENT_TO_SERVER:
            enc_key = self.c2s_enc_key
            mac_key = self.c2s_mac_key
        else:
            enc_key = self.s2c_enc_key
            mac_key = self.s2c_mac_key
        
        # VERIFY HMAC BEFORE DECRYPTION (critical for security)
        mac_data = header + iv + ciphertext
        if not verify_hmac(mac_key, mac_data, received_mac):
            raise ValueError("HMAC verification failed")
        
        # Decrypt
        try:
            padded_plaintext = aes_128_cbc_decrypt(enc_key, iv, ciphertext)
            plaintext = pkcs7_unpad(padded_plaintext)
        except Exception as e:
            raise ValueError(f"Decryption/unpadding failed: {e}")
        
        # Evolve keys and advance round ONLY after successful verification
        nonce = struct.pack('!I', round_num)
        self.evolve_keys(ciphertext, nonce, expected_direction)
        self.round += 1
        
        return opcode, plaintext
    
    def _verify_opcode_for_phase(self, opcode: Opcode):
        """Verify opcode is valid for current protocol phase"""
        if self.phase == ProtocolPhase.INIT:
            if self.is_server:
                if opcode != Opcode.CLIENT_HELLO:
                    raise ValueError(f"Expected CLIENT_HELLO in INIT phase, got {opcode}")
            else:
                if opcode != Opcode.SERVER_CHALLENGE:
                    raise ValueError(f"Expected SERVER_CHALLENGE in INIT phase, got {opcode}")
        
        elif self.phase == ProtocolPhase.ACTIVE:
            if self.is_server:
                if opcode not in [Opcode.CLIENT_DATA]:
                    raise ValueError(f"Invalid opcode {opcode} in ACTIVE phase")
            else:
                if opcode not in [Opcode.SERVER_AGGR_RESPONSE]:
                    raise ValueError(f"Invalid opcode {opcode} in ACTIVE phase")
        
        elif self.phase == ProtocolPhase.TERMINATED:
            raise ValueError("Session terminated")
    
    def transition_to_active(self):
        """Transition from INIT to ACTIVE phase"""
        if self.phase != ProtocolPhase.INIT:
            raise ValueError(f"Cannot transition to ACTIVE from {self.phase}")
        self.phase = ProtocolPhase.ACTIVE
    
    def terminate(self):
        """Permanently terminate session"""
        self.phase = ProtocolPhase.TERMINATED
