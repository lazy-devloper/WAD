from sqlalchemy import Column, String, Integer, Float, DateTime, Boolean, Text, ForeignKey, JSON
from sqlalchemy.dialects.postgresql import UUID, ARRAY
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
import uuid
from enum import Enum as PyEnum

from . import Base

class ListingStatus(PyEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    SOLD = "sold"
    EXPIRED = "expired"
    SUSPENDED = "suspended"

class ItemCondition(PyEnum):
    NEW = "new"
    LIKE_NEW = "like_new"
    GOOD = "good"
    FAIR = "fair"
    POOR = "poor"

class Listing(Base):
    __tablename__ = "listings"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    seller_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    price = Column(Float, nullable=False)
    
    # Validation and categorization
    condition = Column(String(20), nullable=False)
    category = Column(String(50), nullable=False)
    location = Column(String(100), nullable=False)
    
    # Image handling - store URLs/paths with validation metadata
    image_urls = Column(ARRAY(String), default=[])
    image_count = Column(Integer, default=0)
    primary_image_url = Column(String, nullable=True)
    
    # Listing status
    status = Column(String(20), nullable=False, default=ListingStatus.DRAFT.value)
    expiration_date = Column(DateTime(timezone=True))
    
    # Metadata - can store additional validation data
    metadata = Column(JSON, default={})
    
    # Engagement metrics
    view_count = Column(Integer, default=0)
    favorite_count = Column(Integer, default=0)
    
    # Soft delete and moderation
    is_active = Column(Boolean, default=True)
    is_reported = Column(Boolean, default=False)
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Relationships
    seller = relationship("User", back_populates="listings")
    
    __table_args__ = (
        Index('ix_listings_seller_id', 'seller_id'),
        Index('ix_listings_status', 'status'),
        Index('ix_listings_category', 'category'),
        Index('ix_listings_price', 'price'),
        Index('ix_listings_location', 'location'),
        Index('ix_listings_created_at', 'created_at'),
        Index('ix_listings_active', 'is_active', 'status'),
    )