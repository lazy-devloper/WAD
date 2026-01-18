from fastapi import APIRouter, Depends, HTTPException, status, Form
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from typing import Optional
from pydantic import BaseModel, EmailStr, validator
import re
import uuid

from ..models import get_db, User, UserRole
from ..services.auth_service import auth_service
from ..services.encryption_service import encryption_service
from ..utils.validators import validate_password, validate_username, validate_phone

router = APIRouter()

class UserRegistration(BaseModel):
    email: EmailStr
    username: str
    password: str
    phone: Optional[str] = None
    address: Optional[str] = None
    full_name: Optional[str] = None
    role: str = "buyer"
    
    @validator('username')
    def username_valid(cls, v):
        if not validate_username(v):
            raise ValueError('Username must be 3-20 characters, alphanumeric with underscores')
        return v
    
    @validator('password')
    def password_valid(cls, v):
        if not validate_password(v):
            raise ValueError('Password must be at least 8 characters with uppercase, lowercase, number, and special character')
        return v
    
    @validator('phone')
    def phone_valid(cls, v):
        if v and not validate_phone(v):
            raise ValueError('Invalid phone number format')
        return v
    
    @validator('role')
    def role_valid(cls, v):
        valid_roles = [role.value for role in UserRole]
        if v not in valid_roles:
            raise ValueError(f'Role must be one of {valid_roles}')
        return v

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user_id: str
    role: str

class RefreshTokenRequest(BaseModel):
    refresh_token: str

@router.post("/register", response_model=dict, status_code=status.HTTP_201_CREATED)
async def register_user(user_data: UserRegistration, db: Session = Depends(get_db)):
    """
    Register a new user with secure password hashing and encrypted PII.
    """
    # Check for existing user
    existing_user = db.query(User).filter(
        (User.email == user_data.email) | (User.username == user_data.username)
    ).first()
    
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email or username already registered"
        )
    
    # Hash password
    password_hash = auth_service.get_password_hash(user_data.password)
    
    # Encrypt sensitive PII data
    encrypted_phone = encryption_service.encrypt(user_data.phone) if user_data.phone else None
    encrypted_address = encryption_service.encrypt(user_data.address) if user_data.address else None
    encrypted_full_name = encryption_service.encrypt(user_data.full_name) if user_data.full_name else None
    
    # Create new user
    new_user = User(
        email=user_data.email,
        username=user_data.username,
        password_hash=password_hash,
        role=user_data.role,
        phone_encrypted=encrypted_phone,
        address_encrypted=encrypted_address,
        full_name_encrypted=encrypted_full_name,
        is_active=True,
        failed_login_attempts=0
    )
    
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    # Generate tokens
    access_token = auth_service.create_access_token({
        "sub": str(new_user.id),
        "email": new_user.email,
        "role": new_user.role
    })
    
    refresh_token = auth_service.create_refresh_token({
        "sub": str(new_user.id),
        "email": new_user.email,
        "role": new_user.role
    })
    
    return {
        "message": "User registered successfully",
        "user_id": str(new_user.id),
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": settings.access_token_expire_minutes * 60
    }

@router.post("/login", response_model=TokenResponse)
async def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    """
    OAuth2 compatible token login with rate limiting and account lockout protection.
    """
    # Authenticate user
    user = auth_service.authenticate_user(db, form_data.username, form_data.password)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled"
        )
    
    # Create tokens
    access_token = auth_service.create_access_token({
        "sub": str(user.id),
        "email": user.email,
        "role": user.role
    })
    
    refresh_token = auth_service.create_refresh_token({
        "sub": str(user.id),
        "email": user.email,
        "role": user.role
    })
    
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": settings.access_token_expire_minutes * 60,
        "user_id": str(user.id),
        "role": user.role
    }

@router.post("/refresh", response_model=dict)
async def refresh_access_token(refresh_request: RefreshTokenRequest, db: Session = Depends(get_db)):
    """
    Refresh access token using a valid refresh token.
    """
    new_access_token = auth_service.refresh_access_token(refresh_request.refresh_token, db)
    
    if not new_access_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token"
        )
    
    return {
        "access_token": new_access_token,
        "token_type": "bearer",
        "expires_in": settings.access_token_expire_minutes * 60
    }

@router.post("/logout", response_model=dict)
async def logout(token: str, db: Session = Depends(get_db)):
    """
    Logout by blacklisting the current token.
    """
    auth_service.blacklist_token(token)
    
    return {"message": "Successfully logged out"}

@router.get("/me", response_model=dict)
async def get_current_user_info(current_user: User = Depends(auth_service.get_current_user), db: Session = Depends(get_db)):
    """
    Get current user information with masked sensitive data.
    """
    if not current_user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    return auth_service.mask_user_data(current_user, current_user)

@router.get("/verify/{user_id}")
async def verify_user_email(user_id: str, verification_token: str, db: Session = Depends(get_db)):
    """
    Email verification endpoint (implementation placeholder).
    """
    # TODO: Implement email verification with secure tokens
    return {"message": "Email verification endpoint - implement with email service"}