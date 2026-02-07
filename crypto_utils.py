"""
Cryptographic Utilities for Symmetric-Key Protocol
Contains ONLY cryptographic primitives (AES-CBC, PKCS#7, HMAC)
NO protocol or networking logic allowed here
"""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, hmac
import os


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    """
    Apply PKCS#7 padding manually
    
    Args:
        data: Data to pad
        block_size: Block size (16 bytes for AES)
    
    Returns:
        Padded data
    """
    padding_length = block_size - (len(data) % block_size)
    padding = bytes([padding_length] * padding_length)
    return data + padding


def pkcs7_unpad(data: bytes) -> bytes:
    """
    Remove PKCS#7 padding manually
    
    Args:
        data: Padded data
    
    Returns:
        Unpadded data
    
    Raises:
        ValueError: If padding is invalid
    """
    if not data:
        raise ValueError("Cannot unpad empty data")
    
    padding_length = data[-1]
    
    # Validate padding
    if padding_length < 1 or padding_length > 16:
        raise ValueError("Invalid padding length")
    
    # Check all padding bytes are correct
    if data[-padding_length:] != bytes([padding_length] * padding_length):
        raise ValueError("Invalid padding bytes")
    
    return data[:-padding_length]


def aes_128_cbc_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt using AES-128-CBC with random IV
    
    Args:
        key: 16-byte encryption key
        plaintext: Data to encrypt (must be pre-padded)
    
    Returns:
        Tuple of (IV, ciphertext)
    """
    if len(key) != 16:
        raise ValueError("Key must be 16 bytes for AES-128")
    
    # Generate random IV
    iv = os.urandom(16)
    
    # Create cipher
    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    encryptor = cipher.encryptor()
    
    # Encrypt
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    
    return iv, ciphertext


def aes_128_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypt using AES-128-CBC
    
    Args:
        key: 16-byte encryption key
        iv: 16-byte initialization vector
        ciphertext: Encrypted data
    
    Returns:
        Decrypted data (still padded)
    """
    if len(key) != 16:
        raise ValueError("Key must be 16 bytes for AES-128")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    
    # Create cipher
    cipher = Cipher(
        algorithms.AES(key),
        modes.CBC(iv),
        backend=default_backend()
    )
    decryptor = cipher.decryptor()
    
    # Decrypt
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()
    
    return plaintext


def compute_hmac(key: bytes, data: bytes) -> bytes:
    """
    Compute HMAC-SHA256
    
    Args:
        key: MAC key
        data: Data to authenticate
    
    Returns:
        32-byte HMAC
    """
    h = hmac.HMAC(key, hashes.SHA256(), backend=default_backend())
    h.update(data)
    return h.finalize()


def verify_hmac(key: bytes, data: bytes, received_mac: bytes) -> bool:
    """
    Verify HMAC-SHA256 using constant-time comparison
    
    Args:
        key: MAC key
        data: Data to authenticate
        received_mac: Received MAC to verify
    
    Returns:
        True if MAC is valid, False otherwise
    """
    expected_mac = compute_hmac(key, data)
    
    # Constant-time comparison to prevent timing attacks
    if len(expected_mac) != len(received_mac):
        return False
    
    result = 0
    for a, b in zip(expected_mac, received_mac):
        result |= a ^ b
    
    return result == 0
