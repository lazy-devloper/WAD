from datetime import datetime, timedelta
from typing import Optional, Tuple
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy.orm import Session
from fastapi import HTTPException, status
import secrets

from ..models import User, UserRole
from ..config import settings

class AuthService:
    """
    Authentication service handling user authentication, JWT token generation,
    password hashing, and account security.
    """
    
    def __init__(self):
        self.pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
        self.blacklisted_tokens = set()  # In production, use Redis
    
    def verify_password(self, plain_password: str, hashed_password: str) -> bool:
        """Verify a password against its hash."""
        return self.pwd_context.verify(plain_password, hashed_password)
    
    def get_password_hash(self, password: str) -> str:
        """Generate a secure hash of a password."""
        return self.pwd_context.hash(password)
    
    def authenticate_user(self, db: Session, username: str, password: str) -> Optional[User]:
        """
        Authenticate a user with username/email and password.
        Implements account lockout after failed attempts.
        """
        user = db.query(User).filter(
            (User.email == username) | (User.username == username)
        ).first()
        
        if not user:
            return None
        
        # Check if account is locked
        if user.locked_until and user.locked_until > datetime.utcnow():
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=f"Account is locked until {user.locked_until}"
            )
        
        # Verify password
        if not self.verify_password(password, user.password_hash):
            # Increment failed attempts
            user.failed_login_attempts += 1
            
            # Lock account if max attempts reached
            if user.failed_login_attempts >= settings.max_login_attempts:
                user.locked_until = datetime.utcnow() + timedelta(minutes=settings.lockout_duration_minutes)
                user.is_active = False
            
            db.commit()
            return None
        
        # Reset failed attempts on successful login
        user.failed_login_attempts = 0
        user.locked_until = None
        user.is_active = True
        db.commit()
        
        return user
    
    def create_access_token(self, data: dict, expires_delta: Optional[timedelta] = None) -> str:
        """Create a JWT access token."""
        to_encode = data.copy()
        
        if expires_delta:
            expire = datetime.utcnow() + expires_delta
        else:
            expire = datetime.utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
        
        to_encode.update({"exp": expire, "type": "access"})
        encoded_jwt = jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)
        
        return encoded_jwt
    
    def create_refresh_token(self, data: dict) -> str:
        """Create a JWT refresh token."""
        to_encode = data.copy()
        expire = datetime.utcnow() + timedelta(days=settings.refresh_token_expire_days)
        
        to_encode.update({
            "exp": expire,
            "type": "refresh",
            "jti": secrets.token_urlsafe(16)  # Unique token ID
        })
        
        encoded_jwt = jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)
        return encoded_jwt
    
    def verify_token(self, token: str, token_type: str = "access") -> Optional[dict]:
        """Verify a JWT token and return its payload."""
        try:
            # Check if token is blacklisted
            if token in self.blacklisted_tokens:
                return None
            
            payload = jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
            
            # Verify token type
            if payload.get("type") != token_type:
                return None
            
            # Check expiration
            exp = payload.get("exp")
            if not exp or datetime.utcfromtimestamp(exp) < datetime.utcnow():
                return None
            
            return payload
        except JWTError:
            return None
    
    def blacklist_token(self, token: str):
        """Add a token to the blacklist (logout functionality)."""
        self.blacklisted_tokens.add(token)
    
    def refresh_access_token(self, refresh_token: str, db: Session) -> Optional[str]:
        """Generate a new access token using a refresh token."""
        payload = self.verify_token(refresh_token, token_type="refresh")
        
        if not payload:
            return None
        
        user_id = payload.get("sub")
        if not user_id:
            return None
        
        # Verify user exists and is active
        user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
        if not user:
            return None
        
        # Create new access token
        access_token = self.create_access_token({
            "sub": str(user.id),
            "email": user.email,
            "role": user.role
        })
        
        return access_token
    
    def get_current_user(self, token: str, db: Session) -> Optional[User]:
        """Get the current user from a JWT token."""
        payload = self.verify_token(token)
        
        if not payload:
            return None
        
        user_id = payload.get("sub")
        if not user_id:
            return None
        
        user = db.query(User).filter(User.id == user_id, User.is_active == True).first()
        return user
    
    def has_permission(self, user: User, required_roles: list) -> bool:
        """Check if user has required role(s)."""
        if not user or not user.is_active:
            return False
        
        if UserRole.ADMIN.value in required_roles:
            return user.role == UserRole.ADMIN.value
        
        return user.role in required_roles
    
    def mask_user_data(self, user: User, current_user: User) -> dict:
        """
        Mask sensitive user data based on authorization level.
        Only the user themselves or admins can see full data.
        """
        is_owner = str(user.id) == str(current_user.id)
        is_admin = current_user.role == UserRole.ADMIN.value
        
        # Determine what fields to show
        base_fields = {
            "id": str(user.id),
            "username": user.username,
            "role": user.role,
            "created_at": user.created_at.isoformat() if user.created_at else None,
            "profile_picture_url": user.profile_picture_url,
        }
        
        if is_owner or is_admin:
            # Show all data for owner or admin
            return {
                **base_fields,
                "email": user.email,
                "phone": user.phone_encrypted,  # Encrypted field
                "address": user.address_encrypted,  # Encrypted field
                "full_name": user.full_name_encrypted,  # Encrypted field
                "is_verified": user.is_verified,
                "is_active": user.is_active,
            }
        else:
            # Public profile view - hide sensitive data
            return base_fields

# Global auth service instance
auth_service = AuthService()