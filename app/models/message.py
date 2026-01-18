from sqlalchemy import Column, String, DateTime, Boolean, Text, ForeignKey
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
import uuid

from . import Base

class Message(Base):
    __tablename__ = "messages"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    sender_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    receiver_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    
    # Encrypted message content for security at rest
    content_encrypted = Column(Text, nullable=False)
    
    # Message metadata
    listing_id = Column(UUID(as_uuid=True), ForeignKey("listings.id"), nullable=True)
    message_type = Column(String(20), default="direct")  # direct, inquiry, system
    
    # Status tracking
    is_read = Column(Boolean, default=False)
    is_deleted_by_sender = Column(Boolean, default=False)
    is_deleted_by_receiver = Column(Boolean, default=False)
    
    # Content safety
    is_flagged = Column(Boolean, default=False)
    content_hash = Column(String(64), nullable=True)  # For duplicate detection
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    read_at = Column(DateTime(timezone=True))
    
    # Relationships
    sender = relationship("User", foreign_keys=[sender_id], back_populates="sent_messages")
    receiver = relationship("User", foreign_keys=[receiver_id], back_populates="received_messages")
    
    __table_args__ = (
        Index('ix_messages_sender_id', 'sender_id'),
        Index('ix_messages_receiver_id', 'receiver_id'),
        Index('ix_messages_listing_id', 'listing_id'),
        Index('ix_messages_created_at', 'created_at'),
        Index('ix_messages_unread', 'receiver_id', 'is_read'),
    )