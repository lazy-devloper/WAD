from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from sqlalchemy import Column, Integer, String, ForeignKey
from sqlalchemy.dialects.postgresql import UUID
import uuid

from ..config import settings

Base = declarative_base()

# Database setup
engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_recycle=3600,
    echo=settings.debug
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Import all models to establish relationships
from .user import User
from .listing import Listing
from .message import Message
from .transaction import Transaction

# Setup relationships
User.listings = relationship("Listing", back_populates="seller", foreign_keys="[Listing.seller_id]")
User.sent_messages = relationship("Message", back_populates="sender", foreign_keys="[Message.sender_id]")
User.received_messages = relationship("Message", back_populates="receiver", foreign_keys="[Message.receiver_id]")
User.purchases = relationship("Transaction", back_populates="buyer", foreign_keys="[Transaction.buyer_id]")
User.sales = relationship("Transaction", back_populates="seller", foreign_keys="[Transaction.seller_id]")

Listing.seller = relationship("User", back_populates="listings", foreign_keys="[Listing.seller_id]")
Listing.transactions = relationship("Transaction", back_populates="listing")

Message.sender = relationship("User", back_populates="sent_messages", foreign_keys="[Message.sender_id]")
Message.receiver = relationship("User", back_populates="received_messages", foreign_keys="[Message.receiver_id]")

Transaction.buyer = relationship("User", back_populates="purchases", foreign_keys="[Transaction.buyer_id]")
Transaction.seller = relationship("User", back_populates="sales", foreign_keys="[Transaction.seller_id]")
Transaction.listing = relationship("Listing", back_populates="transactions")