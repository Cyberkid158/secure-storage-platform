import os
import hashlib

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2

# AES Block Size
BLOCK_SIZE = 16

# ======================================
# GENERATE AES KEY
# ======================================
def generate_key(password, salt):

    key = PBKDF2(
        password,
        salt,
        dkLen=32
    )

    return key

# ======================================
# PAD DATA
# ======================================
def pad(data):

    padding_length = BLOCK_SIZE - len(data) % BLOCK_SIZE

    padding = bytes([padding_length]) * padding_length

    return data + padding

# ======================================
# UNPAD DATA
# ======================================
def unpad(data):

    padding_length = data[-1]

    return data[:-padding_length]

# ======================================
# ENCRYPT FILE
# ======================================
def encrypt_file(file_data, password):

    # Generate random salt
    salt = get_random_bytes(16)

    # Generate AES key
    key = generate_key(password, salt)

    # Generate IV
    iv = get_random_bytes(16)

    # Create AES Cipher
    cipher = AES.new(key, AES.MODE_CBC, iv)

    # Pad data
    padded_data = pad(file_data)

    # Encrypt
    encrypted_data = cipher.encrypt(padded_data)

    # SHA-256 Hash
    file_hash = hashlib.sha256(file_data).hexdigest()

    return salt + iv + encrypted_data, file_hash

# ======================================
# DECRYPT FILE
# ======================================
def decrypt_file(encrypted_data, password):

    # Extract salt
    salt = encrypted_data[:16]

    # Extract IV
    iv = encrypted_data[16:32]

    # Extract encrypted content
    ciphertext = encrypted_data[32:]

    # Generate key
    key = generate_key(password, salt)

    # Create cipher
    cipher = AES.new(key, AES.MODE_CBC, iv)

    # Decrypt
    decrypted_padded = cipher.decrypt(ciphertext)

    # Unpad
    decrypted_data = unpad(decrypted_padded)

    return decrypted_data
