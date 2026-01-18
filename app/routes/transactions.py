from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from typing import Optional
from pydantic import BaseModel
import uuid

from ..models import get_db, User, Transaction, TransactionStatus, Listing
from ..services.transaction_service import transaction_service
from ..services.encryption_service import encryption_service
from ..middleware.auth_middleware import get_current_user, buyer_or_seller

router = APIRouter()

class TransactionCreate(BaseModel):
    listing_id: str
    quantity: int = 1
    payment_method: str = "stripe"
    shipping_address: Optional[str] = None

class TransactionConfirm(BaseModel):
    transaction_id: str

class TransactionUpdateStatus(BaseModel):
    transaction_id: str
    status: str
    notes: Optional[str] = None

class TransactionResponse(BaseModel):
    id: str
    listing_id: str
    buyer_id: str
    seller_id: str
    quantity: int
    unit_price: float
    total_amount: float
    status: str
    buyer_confirmed: bool
    seller_confirmed: bool
    created_at: str

def check_transaction_access(user: User, transaction: Transaction):
    """Verify user can access the transaction."""
    if transaction.buyer_id == user.id or transaction.seller_id == user.id:
        return True
    raise HTTPException(status_code=403, detail="Not authorized to access this transaction")

@router.post("/", response_model=dict, status_code=status.HTTP_201_CREATED)
async def create_transaction(
    transaction_data: TransactionCreate,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Create a new transaction for a listing."""
    # Only buyers can create transactions
    if current_user.role not in ["buyer", "admin"]:
        raise HTTPException(status_code=403, detail="Only buyers can create transactions")
    
    try:
        listing_uuid = uuid.UUID(transaction_data.listing_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid listing ID format")
    
    # Get IP and user agent for security
    ip_address = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent", "unknown")
    
    # Create transaction
    transaction = transaction_service.create_transaction(
        db=db,
        buyer_id=current_user.id,
        listing_id=listing_uuid,
        quantity=transaction_data.quantity,
        payment_method=transaction_data.payment_method,
        ip_address=ip_address,
        user_agent=user_agent
    )
    
    # Encrypt shipping address if provided
    if transaction_data.shipping_address:
        transaction = transaction_service.encrypt_shipping_info(
            transaction_id=transaction.id,
            shipping_address=transaction_data.shipping_address,
            db=db
        )
    
    return {
        "id": str(transaction.id),
        "message": "Transaction created successfully",
        "status": transaction.status,
        "requires_confirmation": "Both buyer and seller must confirm"
    }

@router.get("/my-transactions", response_model=dict)
async def get_my_transactions(
    transaction_type: str = "all",
    status: Optional[str] = None,
    page: int = 1,
    per_page: int = 20,
    current_user: User = Depends(buyer_or_seller),
    db: Session = Depends(get_db)
):
    """Get transactions for current user."""
    result = transaction_service.get_user_transactions(
        db=db,
        user_id=current_user.id,
        transaction_type=transaction_type,
        status=status,
        page=page,
        per_page=per_page
    )
    
    transactions_data = []
    for transaction in result["transactions"]:
        listing = db.query(Listing).filter(Listing.id == transaction.listing_id).first()
        
        # Decrypt shipping address if present
        shipping_address = None
        if transaction.shipping_address_encrypted:
            try:
                shipping_address = encryption_service.decrypt(transaction.shipping_address_encrypted)
            except:
                shipping_address = "[Unable to decrypt]"
        
        # Mask sensitive payment details
        payment_details = transaction.payment_details_encrypted
        if payment_details and isinstance(payment_details, dict):
            payment_details = encryption_service.mask_sensitive_data(payment_details, ['card_number', 'cvv'])
        
        transactions_data.append({
            "id": str(transaction.id),
            "listing_id": str(transaction.listing_id),
            "listing_title": listing.title if listing else "Unknown",
            "buyer_id": str(transaction.buyer_id),
            "seller_id": str(transaction.seller_id),
            "quantity": transaction.quantity,
            "unit_price": transaction.unit_price,
            "total_amount": transaction.total_amount,
            "status": transaction.status,
            "buyer_confirmed": transaction.buyer_confirmed,
            "seller_confirmed": transaction.seller_confirmed,
            "buyer_confirmed_at": transaction.buyer_confirmed_at.isoformat() if transaction.buyer_confirmed_at else None,
            "seller_confirmed_at": transaction.seller_confirmed_at.isoformat() if transaction.seller_confirmed_at else None,
            "payment_method": transaction.payment_method,
            "payment_status": transaction.payment_status,
            "shipping_address": shipping_address,
            "tracking_number": transaction.tracking_number,
            "is_disputed": transaction.is_disputed,
            "dispute_reason": transaction.dispute_reason,
            "created_at": transaction.created_at.isoformat(),
            "updated_at": transaction.updated_at.isoformat() if transaction.updated_at else None,
            "completed_at": transaction.completed_at.isoformat() if transaction.completed_at else None
        })
    
    return {
        "transactions": transactions_data,
        "pagination": {
            "total": result["total"],
            "page": result["page"],
            "per_page": result["per_page"],
            "total_pages": -(-result["total"] // result["per_page"])  # Ceiling division
        }
    }

@router.post("/confirm", response_model=dict)
async def confirm_transaction(
    confirm_data: TransactionConfirm,
    current_user: User = Depends(buyer_or_seller),
    db: Session = Depends(get_db)
):
    """Confirm transaction as buyer or seller."""
    try:
        transaction_uuid = uuid.UUID(confirm_data.transaction_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid transaction ID format")
    
    transaction = db.query(Transaction).filter(Transaction.id == transaction_uuid).first()
    if not transaction:
        raise HTTPException(status_code=404, detail="Transaction not found")
    
    # Check if user can confirm this transaction
    check_transaction_access(current_user, transaction)
    
    # Determine user role in this transaction
    user_role = "buyer" if transaction.buyer_id == current_user.id else "seller"
    
    # Confirm transaction
    updated_transaction = transaction_service.confirm_transaction(
        db=db,
        transaction_id=transaction_uuid,
        user_id=current_user.id,
        user_role=user_role
    )
    
    status_message = f"Transaction confirmed by {user_role}"
    
    # Check if both parties have confirmed
    if updated_transaction.buyer_confirmed and updated_transaction.seller_confirmed:
        status_message += ". Both parties confirmed. Awaiting payment."
    
    return {
        "message": status_message,
        "status": updated_transaction.status,
        "buyer_confirmed": updated_transaction.buyer_confirmed,
        "seller_confirmed": updated_transaction.seller_confirmed
    }

@router.post("/update-status", response_model=dict)
async def update_transaction_status(
    status_data: TransactionUpdateStatus,
    current_user: User = Depends(buyer_or_seller),
    db: Session = Depends(get_db)
):
    """Update transaction status."""
    try:
        transaction_uuid = uuid.UUID(status_data.transaction_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid transaction ID format")
    
    transaction = db.query(Transaction).filter(Transaction.id == transaction_uuid).first()
    if not transaction:
        raise HTTPException(status_code=404, detail="Transaction not found")
    
    # Check if user can update this transaction
    check_transaction_access(current_user, transaction)
    
    # Update status
    updated_transaction = transaction_service.update_transaction_status(
        db=db,
        transaction_id=transaction_uuid,
        new_status=status_data.status,
        user_id=current_user.id,
        notes=status_data.notes
    )
    
    return {
        "message": "Transaction status updated successfully",
        "new_status": updated_transaction.status,
        "transaction_id": str(updated_transaction.id)
    }

@router.post("/raise-dispute", response_model=dict)
async def raise_dispute(
    transaction_id: str,
    dispute_reason: str,
    current_user: User = Depends(buyer_or_seller),
    db: Session = Depends(get_db)
):
    """Raise a dispute on a transaction."""
    try:
        transaction_uuid = uuid.UUID(transaction_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid transaction ID format")
    
    transaction = db.query(Transaction).filter(Transaction.id == transaction_uuid).first()
    if not transaction:
        raise HTTPException(status_code=404, detail="Transaction not found")
    
    # Raise dispute
    updated_transaction = transaction_service.raise_dispute(
        db=db,
        transaction_id=transaction_uuid,
        user_id=current_user.id,
        dispute_reason=dispute_reason
    )
    
    return {
        "message": "Dispute raised successfully",
        "dispute_reason": dispute_reason,
        "transaction_id": str(updated_transaction.id),
        "status": updated_transaction.status
    }

@router.get("/{transaction_id}", response_model=dict)
async def get_transaction(
    transaction_id: str,
    current_user: User = Depends(buyer_or_seller),
    db: Session = Depends(get_db)
):
    """Get transaction details."""
    try:
        transaction_uuid = uuid.UUID(transaction_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid transaction ID format")
    
    transaction = db.query(Transaction).filter(Transaction.id == transaction_uuid).first()
    if not transaction:
        raise HTTPException(status_code=404, detail="Transaction not found")
    
    # Verify access
    check_transaction_access(current_user, transaction)
    
    listing = db.query(Listing).filter(Listing.id == transaction.listing_id).first()
    
    # Decrypt shipping address if present
    shipping_address = None
    if transaction.shipping_address_encrypted:
        try:
            shipping_address = encryption_service.decrypt(transaction.shipping_address_encrypted)
        except:
            shipping_address = "[Unable to decrypt]"
    
    return {
        "id": str(transaction.id),
        "listing_id": str(transaction.listing_id),
        "listing_title": listing.title if listing else "Unknown",
        "buyer_id": str(transaction.buyer_id),
        "seller_id": str(transaction.seller_id),
        "quantity": transaction.quantity,
        "unit_price": transaction.unit_price,
        "total_amount": transaction.total_amount,
        "status": transaction.status,
        "buyer_confirmed": transaction.buyer_confirmed,
        "seller_confirmed": transaction.seller_confirmed,
        "payment_method": transaction.payment_method,
        "payment_status": transaction.payment_status,
        "shipping_address": shipping_address,
        "tracking_number": transaction.tracking_number,
        "is_disputed": transaction.is_disputed,
        "dispute_reason": transaction.dispute_reason,
        "created_at": transaction.created_at.isoformat(),
        "updated_at": transaction.updated_at.isoformat() if transaction.updated_at else None,
        "completed_at": transaction.completed_at.isoformat() if transaction.completed_at else None
    }