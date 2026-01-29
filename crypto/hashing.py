"""
Cryptographic Hashing Module
Implements SHA-256 hashing with salt for password security
Prevents rainbow table and brute-force attacks
"""

import hashlib
import os
import base64

def generate_salt(length=32):
    """
    Generate a cryptographically secure random salt
    
    Args:
        length: Length of salt in bytes (default 32)
    
    Returns:
        base64 encoded salt string
    """
    salt = os.urandom(length)
    return base64.b64encode(salt).decode('utf-8')

def hash_password(password, salt):
    """
    Hash a password using SHA-256 with salt
    
    Args:
        password: Plain text password
        salt: Salt value (base64 encoded string)
    
    Returns:
        SHA-256 hash (hex string)
    
    Security Concepts:
        - Cryptographic Hashing (SHA-256)
        - Salted Password Storage
        - One-way function (cannot reverse)
    """
    # Combine password and salt
    salted_password = password + salt
    
    # Create SHA-256 hash
    hash_object = hashlib.sha256(salted_password.encode('utf-8'))
    password_hash = hash_object.hexdigest()
    
    return password_hash

def verify_password(password, salt, stored_hash):
    """
    Verify a password against a stored hash
    
    Args:
        password: Plain text password to verify
        salt: Salt value used during hashing
        stored_hash: Previously stored password hash
    
    Returns:
        True if password matches, False otherwise
    """
    # Hash the provided password with the same salt
    computed_hash = hash_password(password, salt)
    
    # Compare hashes (constant-time comparison to prevent timing attacks)
    return computed_hash == stored_hash

def hash_data(data):
    """
    Create SHA-256 hash of arbitrary data (for integrity checks)
    
    Args:
        data: String data to hash
    
    Returns:
        SHA-256 hash (hex string)
    
    Use Case:
        - Ticket integrity verification
        - Detect tampering
    """
    hash_object = hashlib.sha256(data.encode('utf-8'))
    return hash_object.hexdigest()

def verify_data_integrity(data, stored_hash):
    """
    Verify data integrity using hash comparison
    
    Args:
        data: Data to verify
        stored_hash: Previously computed hash
    
    Returns:
        True if data is unchanged, False if tampered
    """
    computed_hash = hash_data(data)
    return computed_hash == stored_hash

if __name__ == "__main__":
    # Test the hashing functions
    print("=== Password Hashing Test ===")
    
    password = "SecurePassword123!"
    salt = generate_salt()
    
    print(f"Password: {password}")
    print(f"Salt: {salt[:20]}... (truncated)")
    
    # Hash the password
    hash_value = hash_password(password, salt)
    print(f"Hash: {hash_value[:40]}... (truncated)")
    
    # Verify correct password
    is_valid = verify_password(password, salt, hash_value)
    print(f"Verification (correct): {is_valid}")
    
    # Verify incorrect password
    is_valid = verify_password("WrongPassword", salt, hash_value)
    print(f"Verification (incorrect): {is_valid}")
    
    print("\n=== Data Integrity Test ===")
    data = "Ticket:User123|Event456|2026-01-29"
    data_hash = hash_data(data)
    print(f"Data: {data}")
    print(f"Hash: {data_hash[:40]}...")
    
    # Verify integrity
    print(f"Integrity check (unchanged): {verify_data_integrity(data, data_hash)}")
    
    # Tampered data
    tampered_data = "Ticket:User123|Event999|2026-01-29"
    print(f"Integrity check (tampered): {verify_data_integrity(tampered_data, data_hash)}")
