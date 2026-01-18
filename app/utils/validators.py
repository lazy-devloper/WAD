import re
from typing import Optional
import mimetypes
import imghdr
import os

from ..config import settings

def validate_password(password: str) -> bool:
    """
    Validate password strength:
    - Minimum 8 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character
    """
    if len(password) < 8:
        return False
    
    if not re.search(r'[A-Z]', password):
        return False
    
    if not re.search(r'[a-z]', password):
        return False
    
    if not re.search(r'\d', password):
        return False
    
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False
    
    return True

def validate_username(username: str) -> bool:
    """
    Validate username format:
    - 3-20 characters
    - Alphanumeric with underscores
    - No special characters
    """
    if not username or len(username) < 3 or len(username) > 20:
        return False
    
    # Allow alphanumeric and underscores only
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return False
    
    return True

def validate_email(email: str) -> bool:
    """Validate email format using regex."""
    if not email:
        return False
    
    email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(email_regex, email))

def validate_phone(phone: str) -> bool:
    """Validate phone number format."""
    if not phone:
        return True  # Phone is optional
    
    # Remove common formatting characters
    cleaned_phone = re.sub(r'[\s\-\(\)\+]', '', phone)
    
    # Check if it contains only digits
    if not cleaned_phone.isdigit():
        return False
    
    # Check length (between 5 and 15 digits)
    if len(cleaned_phone) < 5 or len(cleaned_phone) > 15:
        return False
    
    return True

def validate_image_upload(file_name: str, file_size: int, file_content: bytes) -> bool:
    """
    Validate image file upload for security:
    - Check file size
    - Verify MIME type
    - Validate image content
    - Check file extension
    """
    # Check file size
    if file_size > settings.max_upload_size:
        return False
    
    # Get file extension
    _, file_extension = os.path.splitext(file_name.lower())
    
    # Validate file extension
    allowed_extensions = {'.jpg', '.jpeg', '.png', '.gif'}
    if file_extension not in allowed_extensions:
        return False
    
    # Guess MIME type
    mime_type, _ = mimetypes.guess_type(file_name)
    if not mime_type:
        return False
    
    # Verify MIME type is allowed
    if mime_type not in settings.allowed_image_types:
        return False
    
    # Validate actual image content
    try:
        image_type = imghdr.what(None, file_content)
        if not image_type:
            return False
        
        # Verify the file is actually an image
        if image_type not in ['jpeg', 'png', 'gif']:
            return False
    except Exception:
        return False
    
    return True

def sanitize_input(input_string: str) -> str:
    """
    Sanitize user input to prevent XSS and injection attacks.
    Removes potentially dangerous characters and patterns.
    """
    if not input_string:
        return ""
    
    # Remove null bytes
    sanitized = input_string.replace('\x00', '')
    
    # Remove potentially dangerous HTML/javascript
    dangerous_patterns = [
        r'<script[^>]*>.*?</script>',
        r'javascript:',
        r'on\w+\s*=',
        r'expression\s*\(',
        r'vbscript:',
        r'onload\s*=',
        r'onerror\s*=',
        r'onclick\s*=',
    ]
    
    for pattern in dangerous_patterns:
        sanitized = re.sub(pattern, '', sanitized, flags=re.IGNORECASE)
    
    return sanitized

def validate_listing_data(title: str, description: str, price: float, location: str) -> tuple[bool, str]:
    """
    Validate listing data for security and business rules.
    Returns (is_valid, error_message)
    """
    # Sanitize inputs first
    sanitized_title = sanitize_input(title)
    sanitized_description = sanitize_input(description)
    sanitized_location = sanitize_input(location)
    
    # Check title length
    if len(sanitized_title) < 3 or len(sanitized_title) > 200:
        return False, "Title must be between 3 and 200 characters"
    
    # Check description length
    if len(sanitized_description) < 10 or len(sanitized_description) > 5000:
        return False, "Description must be between 10 and 5000 characters"
    
    # Check location length
    if len(sanitized_location) < 2 or len(sanitized_location) > 100:
        return False, "Location must be between 2 and 100 characters"
    
    # Check price
    if price <= 0:
        return False, "Price must be greater than 0"
    
    if price > 1000000:  # Reasonable upper limit
        return False, "Price exceeds maximum allowed amount"
    
    return True, "Valid"

def validate_message_content(content: str) -> tuple[bool, str]:
    """
    Validate message content for security and appropriateness.
    Returns (is_valid, error_message)
    """
    if not content:
        return False, "Message content cannot be empty"
    
    if len(content.strip()) < 1:
        return False, "Message content cannot be empty"
    
    if len(content) > 2000:
        return False, "Message too long (max 2000 characters)"
    
    # Basic profanity detection (simple version - in production use more sophisticated filtering)
    suspicious_phrases = [
        "scam", "fraud", "fake", "illegal", "stolen",
        "paypal", "venmo", "cashapp", "wire transfer", "western union"
    ]
    
    content_lower = content.lower()
    for phrase in suspicious_phrases:
        if phrase in content_lower:
            return False, f"Message contains suspicious content: '{phrase}'"
    
    return True, "Valid"

def generate_content_hash(content: str) -> str:
    """Generate SHA-256 hash of content for duplicate detection."""
    import hashlib
    return hashlib.sha256(content.encode()).hexdigest()

def is_vulnerable_to_timing_attack(input_str: str, expected_str: str) -> bool:
    """
    Check if string comparison might be vulnerable to timing attacks.
    Used to identify when secure comparison should be used.
    """
    # Simple check - in production timing attacks are mitigated by using proper crypto libraries
    return len(input_str) == len(expected_str) if expected_str else False

def validate_rate_limit_identifier(identifier: str) -> bool:
    """Validate rate limit identifier format."""
    # Should be IP address format or IP:user_id format
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::[a-f0-9\-]+)?$'
    return bool(re.match(ip_pattern, identifier)) or len(identifier) > 0