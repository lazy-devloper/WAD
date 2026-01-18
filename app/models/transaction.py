from sqlalchemy import Column, String, DateTime, Float, Boolean, Integer, ForeignKey, JSON
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
import uuid
from enum import Enum as PyEnum

from . import Base

class TransactionStatus(PyEnum):
    PENDING = "pending"              # Order created, awaiting buyer confirmation
    BUYER_CONFIRMED = "buyer_confirmed"  # Buyer confirmed order
    PAYMENT_PENDING = "payment_pending"  # Awaiting payment
    PROCESSING = "processing"        # Payment received, processing
    SHIPPED = "shipped"              # Seller shipped item
    DELIVERED = "delivered"          # Item delivered
    COMPLETED = "completed"          # Transaction completed
    CANCELLED = "cancelled"          # Transaction cancelled
    REFUNDED = "refunded"            # Transaction refunded
    DISPUTED = "disputed"            # Dispute raised
    RESOLVED = "resolved"            # Dispute resolved

class PaymentMethod(PyEnum):
    STRIPE = "stripe"
    PAYPAL = "paypal"
    BANK_TRANSFER = "bank_transfer"
    CASH = "cash"

class Transaction(Base):
    __tablename__ = "transactions"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    listing_id = Column(UUID(as_uuid=True), ForeignKey("listings.id"), nullable=False)
    buyer_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    seller_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    
    # Transaction details
    quantity = Column(Integer, nullable=False, default=1)
    unit_price = Column(Float, nullable=False)
    total_amount = Column(Float, nullable=False)
    
    # Payment information (encrypted)
    payment_details_encrypted = Column(JSON, nullable=True)  # Encrypted payment info
    payment_method = Column(String(20), nullable=False)
    payment_status = Column(String(20), default="pending")
    payment_id = Column(String(100), nullable=True)  # External payment ID
    
    # Order status flow
    status = Column(String(20), nullable=False, default=TransactionStatus.PENDING.value)
    
    # Confirmation flags
    buyer_confirmed = Column(Boolean, default=False)
    seller_confirmed = Column(Boolean, default=False)
    buyer_confirmed_at = Column(DateTime(timezone=True))
    seller_confirmed_at = Column(DateTime(timezone=True))
    
    # Fulfillment details (encrypted for privacy)
    shipping_address_encrypted = Column(String, nullable=True)
    tracking_number = Column(String(100), nullable=True)
    estimated_delivery = Column(DateTime(timezone=True))
    delivered_at = Column(DateTime(timezone=True))
    
    # Dispute tracking
    is_disputed = Column(Boolean, default=False)
    dispute_reason = Column(String, nullable=True)
    dispute_raised_at = Column(DateTime(timezone=True))
    dispute_resolved = Column(Boolean, default=False)
    dispute_outcome = Column(String(20), nullable=True)  # buyer_won, seller_won, mutual_agreement
    
    # Transaction metadata
    metadata = Column(JSON, default={})
    notes = Column(String, nullable=True)  # Internal notes (encrypted)
    
    # Cancellation/Refund tracking
    cancelled_at = Column(DateTime(timezone=True))
    refund_amount = Column(Float, default=0.0)
    refund_reason = Column(String, nullable=True)
    
    # Security & Audit
    ip_address = Column(String(45))  # Can store IPv6
    user_agent = Column(String(256))
    audit_log = Column(JSON, default=[])  # Track all status changes
    
    # Timestamps
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    completed_at = Column(DateTime(timezone=True))
    
    # Relationships
    listing = relationship("Listing", back_populates="transactions")
    buyer = relationship("User", foreign_keys=[buyer_id], back_populates="purchases")
    seller = relationship("User", foreign_keys=[seller_id], back_populates="sales")
    dispute_messages = relationship("DisputeMessage", back_populates="transaction")
    
    __table_args__ = (
        Index('ix_transactions_buyer_id', 'buyer_id'),
        Index('ix_transactions_seller_id', 'seller_id'),
        Index('ix_transactions_listing_id', 'listing_id'),
        Index('ix_transactions_status', 'status'),
        Index('ix_transactions_payment_status', 'payment_status'),
        Index('ix_transactions_created_at', 'created_at'),
        Index('ix_transactions_is_disputed', 'is_disputed'),
    )