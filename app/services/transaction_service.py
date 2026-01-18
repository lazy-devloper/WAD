from datetime import datetime
from typing import Optional, Tuple
from sqlalchemy.orm import Session
from fastapi import HTTPException, status
import uuid

from ..models import Transaction, TransactionStatus, User, Listing
from ..services.encryption_service import encryption_service

class TransactionService:
    
    def create_transaction(
        self,
        db: Session,
        buyer_id: uuid.UUID,
        listing_id: uuid.UUID,
        quantity: int = 1,
        payment_method: str = "stripe",
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Transaction:
        """Create a new transaction with validation."""
        
        listing = db.query(Listing).filter(
            Listing.id == listing_id,
            Listing.is_active == True,
            Listing.status == "active"
        ).first()
        
        if not listing:
            raise HTTPException(status_code=404, detail="Listing not found or not active")
        
        buyer = db.query(User).filter(User.id == buyer_id).first()
        if not buyer:
            raise HTTPException(status_code=404, detail="Buyer not found")
        
        # Prevent seller from buying own listing
        if listing.seller_id == buyer_id:
            raise HTTPException(status_code=400, detail="Cannot purchase your own listing")
        
        total_amount = listing.price * quantity
        
        transaction = Transaction(
            buyer_id=buyer_id,
            seller_id=listing.seller_id,
            listing_id=listing_id,
            quantity=quantity,
            unit_price=listing.price,
            total_amount=total_amount,
            payment_method=payment_method,
            status=TransactionStatus.PENDING.value,
            buyer_confirmed=False,
            seller_confirmed=False,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={
                "created_at": datetime.utcnow().isoformat(),
                "listing_title": listing.title,
                "listing_condition": listing.condition
            }
        )
        
        db.add(transaction)
        db.commit()
        db.refresh(transaction)
        
        return transaction
    
    def confirm_transaction(
        self,
        db: Session,
        transaction_id: uuid.UUID,
        user_id: uuid.UUID,
        user_role: str = "buyer"
    ) -> Transaction:
        """Confirm transaction by buyer or seller."""
        
        transaction = db.query(Transaction).filter(Transaction.id == transaction_id).first()
        if not transaction:
            raise HTTPException(status_code=404, detail="Transaction not found")
        
        # Verify ownership
        if user_role == "buyer":
            if transaction.buyer_id != user_id:
                raise HTTPException(status_code=403, detail="Not authorized to confirm this transaction")
            transaction.buyer_confirmed = True
            transaction.buyer_confirmed_at = datetime.utcnow()
        elif user_role == "seller":
            if transaction.seller_id != user_id:
                raise HTTPException(status_code=403, detail="Not authorized to confirm this transaction")
            transaction.seller_confirmed = True
            transaction.seller_confirmed_at = datetime.utcnow()
        else:
            raise HTTPException(status_code=400, detail="Invalid user role")
        
        # Update status based on confirmations
        if transaction.buyer_confirmed and transaction.seller_confirmed:
            transaction.status = TransactionStatus.PAYMENT_PENDING.value
        elif transaction.buyer_confirmed:
            transaction.status = TransactionStatus.BUYER_CONFIRMED.value
        
        transaction.updated_at = datetime.utcnow()
        db.commit()
        db.refresh(transaction)
        
        return transaction
    
    def update_transaction_status(
        self,
        db: Session,
        transaction_id: uuid.UUID,
        new_status: str,
        user_id: uuid.UUID,
        notes: Optional[str] = None
    ) -> Transaction:
        """Update transaction status with audit trail."""
        
        transaction = db.query(Transaction).filter(Transaction.id == transaction_id).first()
        if not transaction:
            raise HTTPException(status_code=404, detail="Transaction not found")
        
        # Verify user is involved in transaction
        if transaction.buyer_id != user_id and transaction.seller_id != user_id:
            raise HTTPException(status_code=403, detail="Not authorized to modify this transaction")
        
        # Validate status transition
        valid_transitions = self._get_valid_status_transitions(transaction.status)
        if new_status not in valid_transitions:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid status transition from {transaction.status} to {new_status}"
            )
        
        old_status = transaction.status
        transaction.status = new_status
        transaction.updated_at = datetime.utcnow()
        
        # Update completion timestamp
        if new_status == TransactionStatus.COMPLETED.value:
            transaction.completed_at = datetime.utcnow()
        
        # Add to audit log
        audit_entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "user_id": str(user_id),
            "old_status": old_status,
            "new_status": new_status,
            "notes": notes or f"Status changed from {old_status} to {new_status}"
        }
        
        if transaction.audit_log:
            transaction.audit_log.append(audit_entry)
        else:
            transaction.audit_log = [audit_entry]
        
        db.commit()
        db.refresh(transaction)
        
        return transaction
    
    def encrypt_shipping_info(
        self,
        transaction_id: uuid.UUID,
        shipping_address: str,
        db: Session
    ) -> Transaction:
        """Encrypt and store shipping information."""
        
        transaction = db.query(Transaction).filter(Transaction.id == transaction_id).first()
        if not transaction:
            raise HTTPException(status_code=404, detail="Transaction not found")
        
        encrypted_address = encryption_service.encrypt(shipping_address)
        transaction.shipping_address_encrypted = encrypted_address
        
        db.commit()
        db.refresh(transaction)
        
        return transaction
    
    def raise_dispute(
        self,
        db: Session,
        transaction_id: uuid.UUID,
        user_id: uuid.UUID,
        dispute_reason: str
    ) -> Transaction:
        """Raise a dispute on a transaction."""
        
        transaction = db.query(Transaction).filter(Transaction.id == transaction_id).first()
        if not transaction:
            raise HTTPException(status_code=404, detail="Transaction not found")
        
        # Verify user is involved in transaction
        if transaction.buyer_id != user_id and transaction.seller_id != user_id:
            raise HTTPException(status_code=403, detail="Not authorized to dispute this transaction")
        
        # Cannot dispute completed or cancelled transactions
        if transaction.status in [TransactionStatus.COMPLETED.value, TransactionStatus.CANCELLED.value]:
            raise HTTPException(status_code=400, detail="Cannot dispute completed or cancelled transactions")
        
        transaction.is_disputed = True
        transaction.dispute_reason = dispute_reason
        transaction.dispute_raised_at = datetime.utcnow()
        transaction.status = TransactionStatus.DISPUTED.value
        
        db.commit()
        db.refresh(transaction)
        
        return transaction
    
    def get_user_transactions(
        self,
        db: Session,
        user_id: uuid.UUID,
        transaction_type: str = "all",
        status: Optional[str] = None,
        page: int = 1,
        per_page: int = 20
    ):
        """Get transactions for a user with filtering."""
        
        if transaction_type == "purchases":
            query = db.query(Transaction).filter(Transaction.buyer_id == user_id)
        elif transaction_type == "sales":
            query = db.query(Transaction).filter(Transaction.seller_id == user_id)
        else:
            query = db.query(Transaction).filter(
                (Transaction.buyer_id == user_id) | (Transaction.seller_id == user_id)
            )
        
        if status:
            query = query.filter(Transaction.status == status)
        
        total = query.count()
        transactions = query.offset((page - 1) * per_page).limit(per_page).all()
        
        return {
            "transactions": transactions,
            "total": total,
            "page": page,
            "per_page": per_page
        }
    
    def _get_valid_status_transitions(self, current_status: str) -> list:
        """Define valid status transitions for transaction workflow."""
        
        transitions = {
            TransactionStatus.PENDING.value: [TransactionStatus.BUYER_CONFIRMED.value, TransactionStatus.CANCELLED.value],
            TransactionStatus.BUYER_CONFIRMED.value: [TransactionStatus.PAYMENT_PENDING.value, TransactionStatus.CANCELLED.value],
            TransactionStatus.PAYMENT_PENDING.value: [TransactionStatus.PROCESSING.value, TransactionStatus.CANCELLED.value],
            TransactionStatus.PROCESSING.value: [TransactionStatus.SHIPPED.value, TransactionStatus.CANCELLED.value],
            TransactionStatus.SHIPPED.value: [TransactionStatus.DELIVERED.value],
            TransactionStatus.DELIVERED.value: [TransactionStatus.COMPLETED.value, TransactionStatus.DISPUTED.value],
            TransactionStatus.DISPUTED.value: [TransactionStatus.RESOLVED.value, TransactionStatus.REFUNDED.value],
            TransactionStatus.COMPLETED.value: [],
            TransactionStatus.CANCELLED.value: [],
            TransactionStatus.REFUNDED.value: [],
            TransactionStatus.RESOLVED.value: []
        }
        
        return transitions.get(current_status, [])

# Global transaction service instance
transaction_service = TransactionService()