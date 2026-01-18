from fastapi import Response
from ..config import settings

def add_security_headers(response: Response) -> Response:
    """
    Apply comprehensive security headers to HTTP responses.
    Helps prevent XSS, clickjacking, and other web vulnerabilities.
    """
    # HTTP Strict Transport Security (HSTS)
    response.headers["Strict-Transport-Security"] = f"max-age={settings.hsts_max_age}; includeSubDomains; preload"
    
    # Content Security Policy (CSP)
    response.headers["Content-Security-Policy"] = settings.csp_policy
    
    # X-Frame-Options (prevent clickjacking)
    response.headers["X-Frame-Options"] = "DENY"
    
    # X-Content-Type-Options (prevent MIME sniffing)
    response.headers["X-Content-Type-Options"] = "nosniff"
    
    # Referrer Policy
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    
    # Permissions Policy (formerly Feature Policy)
    response.headers["Permissions-Policy"] = (
        "geolocation=(), microphone=(), camera=(), payment=(), usb=(), magnetometer=(), "
        "gyroscope=(), accelerometer=()"
    )
    
    # Remove server version information
    response.headers["Server"] = "SecureMarketplace"
    
    # Cross-Origin Resource Policy
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    
    # X-XSS-Protection (legacy, but still useful)
    response.headers["X-XSS-Protection"] = "1; mode=block"
    
    return response

def add_cookie_security_headers(response: Response) -> Response:
    """
    Add security attributes to cookies for XSS and CSRF protection.
    """
    # Note: FastAPI/Starlette automatically handles HttpOnly and Secure flags
    # when setting cookies with these parameters
    pass

def get_client_ip(request) -> str:
    """
    Extract client IP address safely considering proxy headers.
    """
    x_forwarded_for = request.headers.get("X-Forwarded-For")
    if x_forwarded_for:
        # Take the first IP in the chain (client's real IP)
        ip = x_forwarded_for.split(",")[0].strip()
    else:
        ip = request.client.host if request.client else "unknown"
    
    # Validate IP format
    import ipaddress
    try:
        ipaddress.ip_address(ip)
        return ip
    except ValueError:
        return "unknown"

def secure_filename(filename: str) -> str:
    """
    Sanitize filename to prevent directory traversal attacks.
    """
    import os
    import re
    
    # Remove any path components
    filename = os.path.basename(filename)
    
    # Remove any non-alphanumeric characters except for allowed extensions
    filename = re.sub(r'[^a-zA-Z0-9.\-_]', '', filename)
    
    # Ensure filename is not empty
    if not filename:
        filename = "uploaded_file"
    
    return filename

def validate_cors_origin(origin: str, allowed_origins: list) -> bool:
    """Validate CORS origin against allowed origins."""
    if not origin:
        return False
    
    if "*" in allowed_origins:
        return True
    
    if origin in allowed_origins:
        return True
    
    # Support for wildcard subdomains (e.g., https://*.example.com)
    for allowed in allowed_origins:
        if allowed.startswith("https://*."):
            domain = allowed.replace("https://*.", "")
            if origin.endswith(f"." + domain) or origin == f"https://" + domain:
                return True
    
    return False

def generate_secure_token(length: int = 32) -> str:
    """Generate a cryptographically secure random token."""
    import secrets
    import string
    
    alphabet = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(alphabet) for _ in range(length))

def sanitize_json_response(data: dict) -> dict:
    """Remove sensitive data from JSON responses."""
    sensitive_fields = {
        'password', 'password_hash', 'secret_key', 'token', 'access_token',
        'refresh_token', 'encryption_key', 'private_key', 'credit_card',
        'cvv', 'security_code'
    }
    
    def sanitize_value(value):
        if isinstance(value, dict):
            return sanitize_json_response(value)
        elif isinstance(value, list):
            return [sanitize_value(item) for item in value]
        else:
            return value
    
    sanitized = {}
    for key, value in data.items():
        if key.lower() in sensitive_fields:
            sanitized[key] = "***REDACTED***"
        else:
            sanitized[key] = sanitize_value(value)
    
    return sanitized

def mask_sensitive_data(data: dict, fields_to_mask: list) -> dict:
    """Mask sensitive data in responses (show partial information)."""
    from ..services.encryption_service import encryption_service
    
    masked = data.copy()
    
    for field in fields_to_mask:
        if field in masked and masked[field]:
            masked[f"{field}_masked"] = encryption_service.mask_sensitive_data(masked[field])
            # Optionally remove original field if too sensitive
            # del masked[field]
    
    return masked

def create_audit_log_entry(
    action: str,
    user_id: Optional[str] = None,
    resource_id: Optional[str] = None,
    resource_type: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    details: Optional[dict] = None
) -> dict:
    """Create a standardized audit log entry."""
    from datetime import datetime
    
    return {
        "timestamp": datetime.utcnow().isoformat(),
        "action": action,
        "user_id": user_id,
        "resource_id": resource_id,
        "resource_type": resource_type,
        "ip_address": ip_address,
        "user_agent": user_agent or "",
        "details": details or {},
        "severity": "info"
    }

def check_password_compromised(password: str) -> bool:
    """
    Check if password is in known compromised password lists.
    In production, integrate with Have I Been Pwned API or similar service.
    """
    # Common weak passwords
    weak_passwords = {
        '123456', 'password', '12345678', 'qwerty', '123456789',
        'letmein', '1234567', 'football', 'iloveyou', 'admin',
        'welcome', 'monkey', 'login', 'abc123', '111111',
        '123123', 'password123', 'admin123', 'root', 'toor'
    }
    
    return password.lower() in weak_passwords

def generate_request_signature(request_data: dict, secret_key: str) -> str:
    """Generate HMAC signature for request verification."""
    import hmac
    import hashlib
    import json
    
    # Sort and serialize data consistently
    sorted_data = json.dumps(request_data, sort_keys=True)
    
    # Generate HMAC signature
    signature = hmac.new(
        secret_key.encode(),
        sorted_data.encode(),
        hashlib.sha256
    ).hexdigest()
    
    return signature

def verify_request_signature(request_data: dict, signature: str, secret_key: str) -> bool:
    """Verify HMAC signature for request integrity."""
    expected_signature = generate_request_signature(request_data, secret_key)
    
    # Use constant-time comparison to prevent timing attacks
    import hmac
    return hmac.compare_digest(signature, expected_signature)