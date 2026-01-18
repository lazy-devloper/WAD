from sqlalchemy import Column, String, DateTime, Text, ForeignKey
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
import uuid

from . import Base

class DisputeMessage(Base):
    __tablename__ = "dispute_messages"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    transaction_id = Column(UUID(as_uuid=True), ForeignKey("transactions.id"), nullable=False)
    sender_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    
    # Dispute message content (encrypted)
    content_encrypted = Column(Text, nullable=False)
    
    # Message metadata
    message_type = Column(String(20), default="message")  # message, evidence, resolution
    attachment_url = Column(String, nullable=True)  # Supporting documents
    
    # System status
    is_system_message = Column(Boolean, default=False)  # For system notifications
    is_resolution = Column(Boolean, default=False)     # Official resolution message
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    
    # Relationships
    transaction = relationship("Transaction", back_populates="dispute_messages")
    sender = relationship("User")
    
    __table_args__ = (
        Index('ix_dispute_messages_transaction_id', 'transaction_id'),
        Index('ix_dispute_messages_sender_id', 'sender_id'),
        Index('ix_dispute_messages_created_at', 'created_at'),
    )