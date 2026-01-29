"""
RSA Digital Signature Module
Implements RSA signatures for ticket authenticity and non-repudiation
Ensures tickets cannot be forged
"""

from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
import base64

class RSASignature:
    """
    RSA Digital Signature System
    
    Security Concepts:
        - Asymmetric Cryptography (public/private key pair)
        - Digital Signatures (authenticity + non-repudiation)
        - Only private key holder can sign
        - Anyone with public key can verify
    """
    
    def __init__(self, private_key=None, public_key=None):
        """
        Initialize RSA system
        
        Args:
            private_key: PEM formatted private key string
            public_key: PEM formatted public key string
        """
        if private_key and public_key:
            # Both keys provided
            self.private_key = RSA.import_key(private_key)
            self.public_key = RSA.import_key(public_key)
        elif public_key:
            # Only public key provided (for verification only)
            self.private_key = None
            self.public_key = RSA.import_key(public_key)
        elif private_key:
            # Only private key provided
            self.private_key = RSA.import_key(private_key)
            self.public_key = self.private_key.publickey()
        else:
            # Generate new key pair
            key = RSA.generate(2048)
            self.private_key = key
            self.public_key = key.publickey()
    
    def get_private_key_string(self):
        """Export private key as PEM string"""
        return self.private_key.export_key().decode('utf-8')
    
    def get_public_key_string(self):
        """Export public key as PEM string"""
        return self.public_key.export_key().decode('utf-8')
    
    def sign_data(self, data):
        """
        Create digital signature for data
        
        Args:
            data: String data to sign
        
        Returns:
            base64 encoded signature
        
        Process:
            1. Hash data with SHA-256
            2. Sign hash with private key
            3. Return signature
        
        Security:
            - Only holder of private key can create this signature
            - Tampering with data invalidates signature
        """
        # Create hash of data
        hash_obj = SHA256.new(data.encode('utf-8'))
        
        # Sign hash with private key
        signature = pkcs1_15.new(self.private_key).sign(hash_obj)
        
        # Return base64 encoded signature
        return base64.b64encode(signature).decode('utf-8')
    
    def verify_signature(self, data, signature):
        """
        Verify digital signature
        
        Args:
            data: Original data
            signature: base64 encoded signature
        
        Returns:
            True if signature is valid, False otherwise
        
        Security:
            - Verifies data authenticity (signed by private key holder)
            - Verifies data integrity (not modified after signing)
            - Provides non-repudiation (signer cannot deny signing)
        """
        try:
            # Decode signature
            signature_bytes = base64.b64decode(signature)
            
            # Create hash of data
            hash_obj = SHA256.new(data.encode('utf-8'))
            
            # Verify signature with public key
            pkcs1_15.new(self.public_key).verify(hash_obj, signature_bytes)
            
            return True
        except (ValueError, TypeError):
            return False

def generate_rsa_keypair():
    """
    Generate new RSA-2048 key pair
    
    Returns:
        tuple: (private_key_pem, public_key_pem)
    """
    key = RSA.generate(2048)
    private_key = key.export_key().decode('utf-8')
    public_key = key.publickey().export_key().decode('utf-8')
    return private_key, public_key

if __name__ == "__main__":
    print("=== RSA Digital Signature Test ===\n")
    
    # Create RSA system
    rsa = RSASignature()
    
    print("Public Key (first 100 chars):")
    print(rsa.get_public_key_string()[:100] + "...\n")
    
    print("Private Key (first 100 chars):")
    print(rsa.get_private_key_string()[:100] + "...\n")
    
    # Test data (ticket)
    ticket_data = "Username:JohnDoe|EventID:12345|Timestamp:2026-01-29T00:07:25|Seat:A-42"
    print(f"Ticket Data:\n{ticket_data}\n")
    
    # Sign the ticket
    signature = rsa.sign_data(ticket_data)
    print(f"Digital Signature:\n{signature[:80]}... (truncated)\n")
    
    # Verify signature
    is_valid = rsa.verify_signature(ticket_data, signature)
    print(f"Signature Verification (correct): {is_valid}\n")
    
    # Try to verify tampered data
    tampered_data = "Username:Hacker|EventID:12345|Timestamp:2026-01-29T00:07:25|Seat:A-42"
    is_valid_tampered = rsa.verify_signature(tampered_data, signature)
    print(f"Signature Verification (tampered data): {is_valid_tampered}\n")
    
    # Try to verify with different public key
    print("=== Testing with Different Public Key ===")
    different_rsa = RSASignature()
    is_valid_wrong_key = different_rsa.verify_signature(ticket_data, signature)
    print(f"Signature Verification (wrong public key): {is_valid_wrong_key}")
