"""
AES Encryption Module
Implements AES-256 encryption for ticket confidentiality
Only authorized systems can decrypt ticket data
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import base64

class AESCipher:
    """
    AES-256 Encryption in CBC mode
    
    Security Concepts:
        - Symmetric Encryption (same key for encrypt/decrypt)
        - Confidentiality (data remains secret)
        - 256-bit key strength
    """
    
    def __init__(self, key=None):
        """
        Initialize AES cipher
        
        Args:
            key: 32-byte encryption key (generates new if None)
        """
        if key is None:
            self.key = get_random_bytes(32)  # 256-bit key
        else:
            if isinstance(key, str):
                self.key = base64.b64decode(key)
            else:
                self.key = key
    
    def get_key_string(self):
        """Get base64 encoded key for storage"""
        return base64.b64encode(self.key).decode('utf-8')
    
    def encrypt(self, plaintext):
        """
        Encrypt data using AES-256-CBC
        
        Args:
            plaintext: String data to encrypt
        
        Returns:
            base64 encoded ciphertext with IV prepended
        
        Process:
            1. Generate random IV (Initialization Vector)
            2. Pad plaintext to block size (16 bytes)
            3. Encrypt using AES-CBC
            4. Prepend IV to ciphertext (needed for decryption)
        """
        # Generate random IV (16 bytes for AES)
        iv = get_random_bytes(16)
        
        # Create cipher object
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        
        # Pad and encrypt
        padded_data = pad(plaintext.encode('utf-8'), AES.block_size)
        ciphertext = cipher.encrypt(padded_data)
        
        # Combine IV + ciphertext and encode
        encrypted_data = iv + ciphertext
        return base64.b64encode(encrypted_data).decode('utf-8')
    
    def decrypt(self, encrypted_data):
        """
        Decrypt AES-256-CBC encrypted data
        
        Args:
            encrypted_data: base64 encoded ciphertext with IV
        
        Returns:
            Decrypted plaintext string
        
        Process:
            1. Decode base64
            2. Extract IV (first 16 bytes)
            3. Extract ciphertext (remaining bytes)
            4. Decrypt using AES-CBC
            5. Unpad result
        """
        # Decode base64
        encrypted_bytes = base64.b64decode(encrypted_data)
        
        # Extract IV and ciphertext
        iv = encrypted_bytes[:16]
        ciphertext = encrypted_bytes[16:]
        
        # Create cipher object
        cipher = AES.new(self.key, AES.MODE_CBC, iv)
        
        # Decrypt and unpad
        decrypted_padded = cipher.decrypt(ciphertext)
        decrypted_data = unpad(decrypted_padded, AES.block_size)
        
        return decrypted_data.decode('utf-8')

def generate_aes_key():
    """
    Generate a new AES-256 key
    
    Returns:
        base64 encoded 256-bit key
    """
    key = get_random_bytes(32)
    return base64.b64encode(key).decode('utf-8')

if __name__ == "__main__":
    print("=== AES-256 Encryption Test ===\n")
    
    # Create cipher
    cipher = AESCipher()
    print(f"Encryption Key: {cipher.get_key_string()[:40]}... (truncated)\n")
    
    # Test data (ticket information)
    ticket_data = "Username:JohnDoe|EventID:12345|Timestamp:2026-01-29T00:07:25|Seat:A-42"
    print(f"Original Ticket Data:\n{ticket_data}\n")
    
    # Encrypt
    encrypted = cipher.encrypt(ticket_data)
    print(f"Encrypted Data:\n{encrypted[:60]}... (truncated)\n")
    
    # Decrypt
    decrypted = cipher.decrypt(encrypted)
    print(f"Decrypted Data:\n{decrypted}\n")
    
    # Verify
    print(f"Encryption/Decryption Successful: {ticket_data == decrypted}")
    
    # Demonstrate that wrong key cannot decrypt
    print("\n=== Testing with Wrong Key ===")
    wrong_cipher = AESCipher()
    try:
        wrong_cipher.decrypt(encrypted)
        print("ERROR: Should not decrypt with wrong key!")
    except Exception as e:
        print(f"✅ Correctly failed with wrong key: {type(e).__name__}")
