from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64
import os
from typing import Optional
from ..config import settings

class EncryptionService:
    """
    Encryption service for sensitive data using AES-256-GCM for data at rest.
    Provides authenticated encryption to ensure both confidentiality and integrity.
    """
    
    def __init__(self, encryption_key: Optional[str] = None):
        """
        Initialize encryption service with a 32-byte key for AES-256.
        """
        key = encryption_key or settings.encryption_key
        if not key:
            raise ValueError("Encryption key is required")
        
        # Ensure 32 bytes for AES-256
        if len(key.encode()) != 32:
            # Derive 32-byte key using PBKDF2
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b'wad_marketplace_salt_2024',
                iterations=100000,
                backend=default_backend()
            )
            key_bytes = kdf.derive(key.encode())
        else:
            key_bytes = key.encode()
        
        self.key = key_bytes
        self.aesgcm = AESGCM(self.key)
    
    def encrypt(self, plaintext: str) -> str:
        """
        Encrypt plaintext using AES-256-GCM.
        Returns base64 encoded ciphertext with nonce.
        """
        if not plaintext:
            return ""
        
        try:
            # Generate random 12-byte nonce (GCM standard)
            nonce = os.urandom(12)
            
            # Encrypt the data
            ciphertext = self.aesgcm.encrypt(nonce, plaintext.encode(), None)
            
            # Combine nonce and ciphertext, then base64 encode
            combined = nonce + ciphertext
            return base64.b64encode(combined).decode('utf-8')
        except Exception as e:
            raise Exception(f"Encryption failed: {str(e)}")
    
    def decrypt(self, encrypted_data: str) -> str:
        """
        Decrypt ciphertext using AES-256-GCM.
        Returns decrypted plaintext string.
        """
        if not encrypted_data:
            return ""
        
        try:
            # Base64 decode
            combined = base64.b64decode(encrypted_data)
            
            # Extract nonce (first 12 bytes)
            nonce = combined[:12]
            ciphertext = combined[12:]
            
            # Decrypt the data
            plaintext = self.aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext.decode('utf-8')
        except Exception as e:
            # Log error but don't expose details to prevent timing attacks
            raise Exception("Decryption failed: Invalid data or corrupted ciphertext")
    
    def mask_sensitive_data(self, data: str, visible_chars: int = 4) -> str:
        """
        Mask sensitive data showing only last N characters.
        Used for displaying masked versions of data in API responses.
        """
        if not data:
            return ""
        
        if len(data) <= visible_chars:
            return "*" * len(data)
        
        return "*" * (len(data) - visible_chars) + data[-visible_chars:]
    
    def mask_credit_card(self, card_number: str) -> str:
        """Mask credit card number showing only last 4 digits."""
        if not card_number:
            return ""
        
        # Keep only last 4 digits
        cleaned = ''.join(filter(str.isdigit, card_number))
        if len(card_number) < 4:
            return "*" * len(card_number)
        
        return "*" * (len(cleaned) - 4) + cleaned[-4:]
    
    def mask_email(self, email: str) -> str:
        """Mask email address for privacy."""
        if not email or '@' not in email:
            return email
        
        username, domain = email.split('@', 1)
        if len(username) <= 2:
            return f"{username[0]}*@{domain}"
        
        masked_username = username[0] + '*' * (len(username) - 2) + username[-1]
        return f"{masked_username}@{domain}"

# Global encryption service instance
encryption_service = EncryptionService()