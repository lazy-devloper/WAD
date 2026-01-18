from sqlalchemy import Column, String, DateTime, Boolean, Integer, Enum, Index
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func
import uuid
from enum import Enum as PyEnum

from . import Base

class UserRole(PyEnum):
    BUYER = "buyer"
    SELLER = "seller" 
    ADMIN = "admin"

class User(Base):
    __tablename__ = "users"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email = Column(String, unique=True, nullable=False, index=True)
    username = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)
    role = Column(String, nullable=False, default=UserRole.BUYER.value)
    
    # Encrypted PII fields
    phone_encrypted = Column(String)  # AES-256 encrypted
    address_encrypted = Column(String)  # AES-256 encrypted
    full_name_encrypted = Column(String)  # AES-256 encrypted
    
    # Security fields
    is_active = Column(Boolean, default=True)
    is_verified = Column(Boolean, default=False)
    failed_login_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Profile
    profile_picture_url = Column(String, nullable=True)
    
    __table_args__ = (
        Index('ix_users_email_active', 'email', 'is_active'),
        Index('ix_users_role', 'role'),
    )