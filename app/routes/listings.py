from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Query, Form
from sqlalchemy.orm import Session, joinedload
from typing import List, Optional
from pydantic import BaseModel
import uuid
import os
import shutil
from datetime import datetime, timedelta
import mimetypes
import imghdr

from ..models import get_db, User, Listing, UserRole, ListingStatus, Base
from ..services.auth_service import auth_service
from ..utils.validators import validate_image_upload
from ..middleware.auth_middleware import require_role, get_current_user

router = APIRouter()

class ListingCreate(BaseModel):
    title: str
    description: str
    price: float
    condition: str
    category: str
    location: str

class ListingUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    price: Optional[float] = None
    condition: Optional[str] = None
    category: Optional[str] = None
    location: Optional[str] = None
    status: Optional[str] = None

class ListingResponse(BaseModel):
    id: str
    title: str
    description: str
    price: float
    condition: str
    category: str
    location: str
    seller_id: str
    status: str
    image_urls: List[str]
    image_count: int
    primary_image_url: Optional[str]
    created_at: str
    updated_at: Optional[str]

class ListingListResponse(BaseModel):
    listings: List[dict]
    total: int
    page: int
    per_page: int

def check_ownership(current_user: User, listing: Listing):
    """Verify current user owns the listing or is admin."""
    if str(listing.seller_id) != str(current_user.id) and current_user.role != UserRole.ADMIN.value:
        raise HTTPException(status_code=403, detail="Not authorized to modify this listing")

def validate_listing_status(status: str):
    valid_statuses = [s.value for s in ListingStatus]
    if status not in valid_statuses:
        raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of: {valid_statuses}")

@router.post("/", response_model=dict, status_code=status.HTTP_201_CREATED)
async def create_listing(
    listing: ListingCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Create a new listing. Only sellers and admins can create listings."""
    # Authorization check
    if current_user.role not in [UserRole.SELLER.value, UserRole.ADMIN.value]:
        raise HTTPException(status_code=403, detail="Only sellers can create listings")
    
    new_listing = Listing(
        seller_id=current_user.id,
        title=listing.title,
        description=listing.description,
        price=listing.price,
        condition=listing.condition,
        category=listing.category,
        location=listing.location,
        status=ListingStatus.DRAFT.value,
        expiration_date=datetime.utcnow() + timedelta(days=30)
    )
    
    db.add(new_listing)
    db.commit()
    db.refresh(new_listing)
    
    return {
        "id": str(new_listing.id),
        "message": "Listing created successfully",
        "status": new_listing.status
    }

@router.get("/", response_model=ListingListResponse)
async def get_listings(
    search: Optional[str] = Query(None, description="Search in title and description"),
    category: Optional[str] = Query(None),
    min_price: Optional[float] = Query(None, ge=0),
    max_price: Optional[float] = Query(None, ge=0),
    condition: Optional[str] = Query(None),
    location: Optional[str] = Query(None),
    status: Optional[str] = Query(None, default=ListingStatus.ACTIVE.value),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Get listings with search and filter capabilities."""
    query = db.query(Listing).options(joinedload(Listing.seller))
    
    # Apply filters
    if search:
        query = query.filter(
            (Listing.title.ilike(f"%{search}%")) |
            (Listing.description.ilike(f"%{search}%"))
        )
    
    if category:
        query = query.filter(Listing.category.ilike(f"%{category}%"))
    
    if min_price is not None:
        query = query.filter(Listing.price >= min_price)
    
    if max_price is not None:
        query = query.filter(Listing.price <= max_price)
    
    if condition:
        query = query.filter(Listing.condition.ilike(f"%{condition}%"))
    
    if location:
        query = query.filter(Listing.location.ilike(f"%{location}%"))
    
    if status:
        query = query.filter(Listing.status == status)
    
    # Only show active listings to non-owners
    if not (current_user and current_user.role == UserRole.ADMIN.value):
        query = query.filter(Listing.is_active == True)
    
    # Pagination
    total = query.count()
    listings = query.offset((page - 1) * per_page).limit(per_page).all()
    
    for listing in listings:
        listing.view_count += 1
    db.commit()
    
    return {
        "listings": [
            {
                "id": str(listing.id),
                "title": listing.title,
                "description": listing.description,
                "price": listing.price,
                "condition": listing.condition,
                "category": listing.category,
                "location": listing.location,
                "seller_id": str(listing.seller_id),
                "status": listing.status,
                "image_urls": listing.image_urls or [],
                "image_count": listing.image_count,
                "primary_image_url": listing.primary_image_url,
                "created_at": listing.created_at.isoformat(),
                "updated_at": listing.updated_at.isoformat() if listing.updated_at else None
            }
            for listing in listings
        ],
        "total": total,
        "page": page,
        "per_page": per_page
    }

@router.get("/{listing_id}", response_model=dict)
async def get_listing(
    listing_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Get a specific listing by ID."""
    try:
        listing_uuid = uuid.UUID(listing_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid listing ID format")
    
    listing = db.query(Listing).options(joinedload(Listing.seller)).filter(Listing.id == listing_uuid).first()
    
    if not listing:
        raise HTTPException(status_code=404, detail="Listing not found")
    
    # Update view count
    listing.view_count += 1
    db.commit()
    
    result = {
        "id": str(listing.id),
        "title": listing.title,
        "description": listing.description,
        "price": listing.price,
        "condition": listing.condition,
        "category": listing.category,
        "location": listing.location,
        "seller_id": str(listing.seller_id),
        "status": listing.status,
        "image_urls": listing.image_urls or [],
        "image_count": listing.image_count,
        "primary_image_url": listing.primary_image_url,
        "view_count": listing.view_count,
        "favorite_count": listing.favorite_count,
        "created_at": listing.created_at.isoformat(),
        "updated_at": listing.updated_at.isoformat() if listing.updated_at else None,
        "expiration_date": listing.expiration_date.isoformat() if listing.expiration_date else None
    }
    
    return result

@router.put("/{listing_id}", response_model=dict)
async def update_listing(
    listing_id: str,
    listing_update: ListingUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Update a listing. Only the seller who created it can update."""
    try:
        listing_uuid = uuid.UUID(listing_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid listing ID format")
    
    listing = db.query(Listing).filter(Listing.id == listing_uuid).first()
    
    if not listing:
        raise HTTPException(status_code=404, detail="Listing not found")
    
    # Process update with ownership verification
    update_data = listing_update.dict(exclude_unset=True)
    
    for field, value in update_data.items():
        if field == "status":
            validate_listing_status(value)
        setattr(listing, field, value)
    
    db.commit()
    db.refresh(listing)
    
    return {
        "id": str(listing.id),
        "message": "Listing updated successfully",
        "updated_fields": list(update_data.keys())
    }

@router.delete("/{listing_id}", response_model=dict)
async def delete_listing(
    listing_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Delete a listing (soft delete). Only the seller who created it can delete."""
    try:
        listing_uuid = uuid.UUID(listing_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid listing ID format")
    
    listing = db.query(Listing).filter(Listing.id == listing_uuid).first()
    
    if not listing:
        raise HTTPException(status_code=404, detail="Listing not found")
    
    listing.is_active = False
    listing.status = ListingStatus.SUSPENDED.value
    listing.updated_at = datetime.utcnow()
    
    db.commit()
    
    return {"message": "Listing deleted successfully"}

@router.api_route("/{listing_id}/update-status", methods=["PATCH", "PUT"], response_model=dict)
async def update_listing_status(
    listing_id: str,
    status: str = Form(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Update listing status with validation."""
    try:
        listing_uuid = uuid.UUID(listing_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid listing ID format")
    
    validate_listing_status(status)
    
    listing = db.query(Listing).filter(Listing.id == listing_uuid).first()
    
    if not listing:
        raise HTTPException(status_code=404, detail="Listing not found")
    
    listing.status = status
    if status == ListingStatus.ACTIVE.value:
        listing.expiration_date = datetime.utcnow() + timedelta(days=30)
    
    db.commit()
    
    return {
        "message": "Status updated successfully",
        "new_status": status
    }