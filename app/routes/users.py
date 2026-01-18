from fastapi import APIRouter, Depends, HTTPException, status, File, UploadFile
from sqlalchemy.orm import Session
from typing import Optional
from pydantic import BaseModel, EmailStr, validator
import uuid
import os
import shutil
from tempfile import NamedTemporaryFile

from ..models import get_db, User, UserRole
from ..services.auth_service import auth_service
from ..services.encryption_service import encryption_service
from ..middleware.auth_middleware import get_current_user, require_admin
from ..utils.validators import validate_phone, sanitize_input

router = APIRouter()

class UserProfileUpdate(BaseModel):
    phone: Optional[str] = None
    address: Optional[str] = None
    full_name: Optional[str] = None
    profile_picture_url: Optional[str] = None
    
    @validator('phone')
    def phone_valid(cls, v):
        if v and not validate_phone(v):
            raise ValueError('Invalid phone number format')
        return v

class UserProfileResponse(BaseModel):
    id: str
    username: str
    email: str
    role: str
    created_at: str
    profile_picture_url: Optional[str]
    # Encrypted fields (depending on authorization)
    phone: Optional[str] = None
    address: Optional[str] = None
    full_name: Optional[str] = None

@router.get("/me", response_model=dict)
async def get_my_profile(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get current user's profile with all their data."""
    if not current_user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    # Decrypt sensitive data
    phone = encryption_service.decrypt(current_user.phone_encrypted) if current_user.phone_encrypted else None
    address = encryption_service.decrypt(current_user.address_encrypted) if current_user.address_encrypted else None
    full_name = encryption_service.decrypt(current_user.full_name_encrypted) if current_user.full_name_encrypted else None
    
    return {
        "id": str(current_user.id),
        "username": current_user.username,
        "email": current_user.email,  # Email is not encrypted, it's used for login
        "role": current_user.role,
        "is_active": current_user.is_active,
        "is_verified": current_user.is_verified,
        "phone": phone,
        "address": address,
        "full_name": full_name,
        "profile_picture_url": current_user.profile_picture_url,
        "created_at": current_user.created_at.isoformat(),
        "updated_at": current_user.updated_at.isoformat() if current_user.updated_at else None
    }

@router.put("/me", response_model=dict)
async def update_my_profile(
    profile_update: UserProfileUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Update current user's profile."""
    if not current_user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    update_data = profile_update.dict(exclude_unset=True)
    
    # Sanitize and encrypt PII fields
    if 'phone' in update_data:
        if update_data['phone']:
            sanitized_phone = sanitize_input(update_data['phone'])
            current_user.phone_encrypted = encryption_service.encrypt(sanitized_phone)
        else:
            current_user.phone_encrypted = None
    
    if 'address' in update_data:
        if update_data['address']:
            sanitized_address = sanitize_input(update_data['address'])
            current_user.address_encrypted = encryption_service.encrypt(sanitized_address)
        else:
            current_user.address_encrypted = None
    
    if 'full_name' in update_data:
        if update_data['full_name']:
            sanitized_name = sanitize_input(update_data['full_name'])
            current_user.full_name_encrypted = encryption_service.encrypt(sanitized_name)
        else:
            current_user.full_name_encrypted = None
    
    if 'profile_picture_url' in update_data:
        current_user.profile_picture_url = update_data['profile_picture_url']
    
    db.commit()
    db.refresh(current_user)
    
    return {"message": "Profile updated successfully"}

@router.get("/{user_id}", response_model=dict)
async def get_user_profile(
    user_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get user profile by ID. Shows full data only to the user themselves or admins."""
    try:
        user_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid user ID format")
    
    user = db.query(User).filter(User.id == user_uuid).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Check authorization - only owner or admin can see full profile
    is_owner = str(user.id) == str(current_user.id)
    is_admin = current_user.role == UserRole.ADMIN.value
    
    # Return data based on authorization level
    if is_owner or is_admin:
        # Full profile access
        phone = encryption_service.decrypt(user.phone_encrypted) if user.phone_encrypted else None
        address = encryption_service.decrypt(user.address_encrypted) if user.address_encrypted else None
        full_name = encryption_service.decrypt(user.full_name_encrypted) if user.full_name_encrypted else None
        
        return {
            "id": str(user.id),
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "is_active": user.is_active,
            "is_verified": user.is_verified,
            "phone": phone,
            "address": address,
            "full_name": full_name,
            "profile_picture_url": user.profile_picture_url,
            "created_at": user.created_at.isoformat(),
            "updated_at": user.updated_at.isoformat() if user.updated_at else None,
            "failed_login_attempts": user.failed_login_attempts if is_admin else None,
            "locked_until": user.locked_until.isoformat() if user.locked_until and is_admin else None
        }
    else:
        # Public profile view
        return {
            "id": str(user.id),
            "username": user.username,
            "role": user.role,
            "profile_picture_url": user.profile_picture_url,
            "created_at": user.created_at.isoformat()
        }

@router.put("/{user_id}/role", response_model=dict)
async def update_user_role(
    user_id: str,
    new_role: str,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Update user role (admin only)."""
    try:
        user_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid user ID format")
    
    # Validate role
    valid_roles = [role.value for role in UserRole]
    if new_role not in valid_roles:
        raise HTTPException(status_code=400, detail=f"Invalid role. Must be one of: {valid_roles}")
    
    user = db.query(User).filter(User.id == user_uuid).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Prevent admin from demoting themselves accidentally
    if str(user.id) == str(current_user.id) and new_role != UserRole.ADMIN.value:
        raise HTTPException(status_code=400, detail="Cannot change your own admin role")
    
    user.role = new_role
    db.commit()
    
    return {
        "message": "User role updated successfully",
        "user_id": str(user.id),
        "new_role": new_role
    }

@router.put("/{user_id}/deactivate", response_model=dict)
async def deactivate_user(
    user_id: str,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Deactivate user account (admin only)."""
    try:
        user_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid user ID format")
    
    user = db.query(User).filter(User.id == user_uuid).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Prevent deactivating yourself
    if str(user.id) == str(current_user.id):
        raise HTTPException(status_code=400, detail="Cannot deactivate your own account")
    
    user.is_active = False
    db.commit()
    
    return {"message": "User account deactivated successfully"}

@router.post("/{user_id}/profile-picture", response_model=dict)
async def upload_profile_picture(
    user_id: str,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Upload profile picture with validation."""
    try:
        user_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid user ID format")
    
    # Verify user is updating their own profile or is admin
    if str(user_uuid) != str(current_user.id) and current_user.role != UserRole.ADMIN.value:
        raise HTTPException(status_code=403, detail="Not authorized to update this profile")
    
    user = db.query(User).filter(User.id == user_uuid).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Validate file
    content = await file.read()
    from ..utils.validators import validate_image_upload
    if not validate_image_upload(file.filename, len(content), content):
        raise HTTPException(status_code=400, detail="Invalid image file")
    
    # Save file (in production, use S3 or similar)
    file_extension = file.filename.split('.')[-1]
    filename = f"profile_{user.id}.{file_extension}"
    file_path = f"uploads/profiles/{filename}"
    
    os.makedirs("uploads/profiles", exist_ok=True)
    with open(file_path, "wb") as buffer:
        buffer.write(content)
    
    # Update user profile picture URL
    user.profile_picture_url = f"/uploads/profiles/{filename}"
    db.commit()
    
    return {
        "message": "Profile picture uploaded successfully",
        "file_path": file_path,
        "url": user.profile_picture_url
    }

@router.get("/me/stats", response_model=dict)
async def get_my_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get current user's statistics."""
    if not current_user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    from .messages import get_messages
    from sqlalchemy import func
    
    # Get unread message count
    unread_messages = db.query(func.count('*')).select_from(User.__table__.name).filter(
        User.id == current_user.id
    ).scalar()  # Placeholder
    
    # In real implementation, you'd query the Message model
    unread_count = 0  # Simplified
    
    # Get listing stats if seller
    active_listings = 0
    sold_items = 0
    if current_user.role in ["seller", "admin"]:
        from ..models import Listing
        active_listings = db.query(Listing).filter(
            Listing.seller_id == current_user.id,
            Listing.is_active == True,
            Listing.status == "active"
        ).count()
        
        sold_items = db.query(Listing).filter(
            Listing.seller_id == current_user.id,
            Listing.status == "sold"
        ).count()
    
    return {
        "user_id": str(current_user.id),
        "role": current_user.role,
        "unread_messages": unread_count,
        "active_listings": active_listings,
        "sold_items": sold_items
    }