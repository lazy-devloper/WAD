import os
from typing import Optional
from dotenv import load_dotenv
from pydantic_settings import BaseSettings

load_dotenv()

class Settings(BaseSettings):
    # Database
    database_url: str = os.getenv("DATABASE_URL", "postgresql://admin:admin@localhost:5432/marketplace")
    
    # Security
    secret_key: str = os.getenv("SECRET_KEY", "your-secret-key-change-this-in-production")
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    
    # Encryption
    encryption_key: str = os.getenv("ENCRYPTION_KEY", "32-byte-key-for-aes-256-encryption")
    
    # Server
    app_name: str = "P2P Marketplace"
    debug: bool = os.getenv("DEBUG", "False").lower() == "true"
    cors_origins: list = ["http://localhost:3000", "https://yourdomain.com"]
    
    # Rate Limiting
    rate_limit_per_minute: int = 100
    
    # File Upload
    max_upload_size: int = 5 * 1024 * 1024  # 5MB
    allowed_image_types: set = {"image/jpeg", "image/png", "image/gif"}
    
    # Security Headers
    hsts_max_age: int = 31536000  # 1 year
    csp_policy: str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:;"
    
    # Account Security
    max_login_attempts: int = 5
    lockout_duration_minutes: int = 15
    
    class Config:
        env_file = ".env"

settings = Settings()