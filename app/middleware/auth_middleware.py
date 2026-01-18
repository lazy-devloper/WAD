from fastapi import Request, HTTPException, Depends, status
from sqlalchemy.orm import Session
from typing import Optional, List
import re

from ..services.auth_service import auth_service
from ..models import get_db, User

async def get_current_user(
    request: Request,
    db: Session = Depends(get_db)
) -> Optional[User]:
    """
    Extract and verify JWT token from Authorization header.
    Returns the current user if authentication is successful.
    """
    auth_header = request.headers.get("Authorization")
    
    if not auth_header:
        return None
    
    # Check for Bearer token format
    if not auth_header.startswith("Bearer "):
        return None
    
    token = auth_header.replace("Bearer ", "")
    
    # Verify token and get user
    user = auth_service.get_current_user(token, db)
    
    if not user:
        return None
    
    # Check if user is active
    if not user.is_active:
        return None
    
    return user

async def require_auth(request: Request, db: Session = Depends(get_db)) -> User:
    """
    Middleware to require authentication for protected routes.
    Raises HTTPException if authentication fails.
    """
    user = await get_current_user(request, db)
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Check account lockout
    if user.locked_until:
        from datetime import datetime
        if user.locked_until > datetime.utcnow():
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account is temporarily locked due to multiple failed login attempts"
            )
    
    return user

def require_role(allowed_roles: List[str]):
    """
    Decorator to require specific user roles for route access.
    Usage: @require_role(["admin", "seller"])
    """
    async def role_checker(
        current_user: User = Depends(require_auth)
    ) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required roles: {allowed_roles}"
            )
        return current_user
    
    return role_checker

async def auth_middleware(request: Request, call_next, db: Session = Depends(get_db)):
    """
    Global authentication middleware that processes requests.
    Adds current_user to request state for downstream use.
    """
    try:
        current_user = await get_current_user(request, db)
        request.state.current_user = current_user
    except HTTPException:
        request.state.current_user = None
    
    response = await call_next(request)
    return response

async def verify_resource_ownership(
    user: User,
    resource_owner_id: str,
    admin_can_access: bool = True
) -> bool:
    """
    Verify if user owns the resource or has admin access.
    Prevents IDOR (Insecure Direct Object Reference) vulnerabilities.
    """
    if str(user.id) == str(resource_owner_id):
        return True
    
    if admin_can_access and user.role == "admin":
        return True
    
    return False

def extract_jwt_payload(request: Request) -> Optional[dict]:
    """
    Extract JWT payload from request without database lookup.
    Useful for checking basic token validity.
    """
    auth_header = request.headers.get("Authorization")
    
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    
    token = auth_header.replace("Bearer ", "")
    
    # Decode without verification for basic info
    try:
        import jwt
        from ..config import settings
        
        # Note: This is a lightweight decode for basic info
        # For full verification, use auth_service.verify_token()
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm], options={"verify_exp": False})
        return payload
    except Exception:
        return None

# Role-based decorators
require_admin = require_role(["admin"])
require_seller = require_role(["seller", "admin"])
require_buyer = require_role(["buyer", "admin"])
buyer_or_seller = require_role(["buyer", "seller", "admin"])