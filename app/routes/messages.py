from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import or_
from typing import List, Optional
from pydantic import BaseModel
import uuid
from datetime import datetime

from ..models import get_db, User, Message, encryption_service
from ..middleware.auth_middleware import get_current_user
from ..utils.validators import validate_message_content, generate_content_hash

router = APIRouter()

class MessageCreate(BaseModel):
    receiver_id: str
    content: str
    listing_id: Optional[str] = None

class MessageResponse(BaseModel):
    id: str
    sender_id: str
    receiver_id: str
    content: str  # Will be decrypted before sending
    listing_id: Optional[str]
    message_type: str
    is_read: bool
    created_at: str

class MessageListResponse(BaseModel):
    messages: List[dict]
    total: int
    unread_count: int

def check_message_access(user: User, message: Message, check_sent: bool = True):
    """Verify user can access the message."""
    if check_sent and message.sender_id == user.id:
        return True
    if message.receiver_id == user.id:
        return True
    
    raise HTTPException(status_code=403, detail="Not authorized to access this message")

@router.post("/", response_model=dict, status_code=status.HTTP_201_CREATED)
async def send_message(
    message: MessageCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Send a new encrypted message."""
    # Validate receiver exists
    try:
        receiver_uuid = uuid.UUID(message.receiver_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid receiver ID format")
    
    receiver = db.query(User).filter(User.id == receiver_uuid, User.is_active == True).first()
    if not receiver:
        raise HTTPException(status_code=404, detail="Receiver not found")
    
    # Validate message content
    is_valid, error_msg = validate_message_content(message.content)
    if not is_valid:
        raise HTTPException(status_code=400, detail=error_msg)
    
    # Encrypt message content
    encrypted_content = encryption_service.encrypt(message.content)
    content_hash = generate_content_hash(message.content)
    
    new_message = Message(
        sender_id=current_user.id,
        receiver_id=receiver_uuid,
        content_encrypted=encrypted_content,
        listing_id=uuid.UUID(message.listing_id) if message.listing_id else None,
        content_hash=content_hash,
        is_read=False,
        message_type="direct"
    )
    
    db.add(new_message)
    db.commit()
    db.refresh(new_message)
    
    # Return decrypted content for immediate display
    decrypted_content = encryption_service.decrypt(encrypted_content)
    
    return {
        "id": str(new_message.id),
        "message": "Message sent successfully",
        "content": decrypted_content
    }

@router.get("/", response_model=MessageListResponse)
async def get_messages(
    conversation_with: Optional[str] = None,
    listing_id: Optional[str] = None,
    page: int = 1,
    per_page: int = 20,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get messages for current user with conversation filtering."""
    query = db.query(Message).filter(
        or_(
            Message.sender_id == current_user.id,
            Message.receiver_id == current_user.id
        )
    )
    
    # Filter by conversation partner
    if conversation_with:
        try:
            partner_uuid = uuid.UUID(conversation_with)
            query = query.filter(
                or_(
                    (Message.sender_id == current_user.id) & (Message.receiver_id == partner_uuid),
                    (Message.receiver_id == current_user.id) & (Message.sender_id == partner_uuid)
                )
            )
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid user ID format")
    
    # Filter by listing
    if listing_id:
        try:
            listing_uuid = uuid.UUID(listing_id)
            query = query.filter(Message.listing_id == listing_uuid)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid listing ID format")
    
    # Exclude messages deleted by current user
    query = query.filter(
        or_(
            (Message.sender_id == current_user.id) & (Message.is_deleted_by_sender == False),
            (Message.receiver_id == current_user.id) & (Message.is_deleted_by_receiver == False)
        )
    )
    
    # Order and paginate
    query = query.order_by(Message.created_at.desc())
    total = query.count()
    messages = query.offset((page - 1) * per_page).limit(per_page).all()
    
    # Mark received messages as read
    for message in messages:
        if message.receiver_id == current_user.id and not message.is_read:
            message.is_read = True
            message.read_at = datetime.utcnow()
    
    db.commit()
    
    # Decrypt messages and format response
    decrypted_messages = []
    for message in messages:
        try:
            decrypted_content = encryption_service.decrypt(message.content_encrypted)
        except:
            decrypted_content = "[Unable to decrypt message]"
        
        decrypted_messages.append({
            "id": str(message.id),
            "sender_id": str(message.sender_id),
            "receiver_id": str(message.receiver_id),
            "content": decrypted_content,
            "listing_id": str(message.listing_id) if message.listing_id else None,
            "message_type": message.message_type,
            "is_read": message.is_read,
            "is_sender": message.sender_id == current_user.id,
            "created_at": message.created_at.isoformat(),
            "read_at": message.read_at.isoformat() if message.read_at else None
        })
    
    # Get unread count
    unread_count = db.query(Message).filter(
        Message.receiver_id == current_user.id,
        Message.is_read == False,
        Message.is_deleted_by_receiver == False
    ).count()
    
    return {
        "messages": decrypted_messages,
        "total": total,
        "unread_count": unread_count,
        "page": page,
        "per_page": per_page
    }

@router.get("/{message_id}", response_model=dict)
async def get_message(
    message_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get a specific message."""
    try:
        message_uuid = uuid.UUID(message_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid message ID format")
    
    message = db.query(Message).filter(Message.id == message_uuid).first()
    
    if not message:
        raise HTTPException(status_code=404, detail="Message not found")
    
    # Verify access
    check_message_access(current_user, message)
    
    # Decrypt content
    try:
        decrypted_content = encryption_service.decrypt(message.content_encrypted)
    except:
        decrypted_content = "[Unable to decrypt message]"
    
    # Mark as read if receiver
    if message.receiver_id == current_user.id and not message.is_read:
        message.is_read = True
        message.read_at = datetime.utcnow()
        db.commit()
    
    return {
        "id": str(message.id),
        "sender_id": str(message.sender_id),
        "receiver_id": str(message.receiver_id),
        "content": decrypted_content,
        "listing_id": str(message.listing_id) if message.listing_id else None,
        "message_type": message.message_type,
        "is_read": message.is_read,
        "is_sender": message.sender_id == current_user.id,
        "content_hash": message.content_hash,
        "created_at": message.created_at.isoformat(),
        "read_at": message.read_at.isoformat() if message.read_at else None
    }

@router.api_route("/{message_id}/mark-read", methods=["PATCH", "PUT"], response_model=dict)
async def mark_message_as_read(
    message_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Mark a message as read."""
    try:
        message_uuid = uuid.UUID(message_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid message ID format")
    
    message = db.query(Message).filter(Message.id == message_uuid).first()
    
    if not message:
        raise HTTPException(status_code=404, detail="Message not found")
    
    # Verify user is receiver
    if message.receiver_id != current_user.id:
        raise HTTPException(status_code=403, detail="Only the receiver can mark message as read")
    
    message.is_read = True
    message.read_at = datetime.utcnow()
    db.commit()
    
    return {"message": "Message marked as read"}

@router.delete("/{message_id}", response_model=dict)
async def delete_message(
    message_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Soft delete a message (hide from user's view)."""
    try:
        message_uuid = uuid.UUID(message_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid message ID format")
    
    message = db.query(Message).filter(Message.id == message_uuid).first()
    
    if not message:
        raise HTTPException(status_code=404, detail="Message not found")
    
    # Mark as deleted for the user
    if message.sender_id == current_user.id:
        message.is_deleted_by_sender = True
    elif message.receiver_id == current_user.id:
        message.is_deleted_by_receiver = True
    else:
        raise HTTPException(status_code=403, detail="Not authorized to delete this message")
    
    db.commit()
    
    return {"message": "Message deleted successfully"}

@router.get("/conversations/list", response_model=dict)
async def get_conversations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get list of conversations for current user."""
    conversations = []
    
    # Get all unique conversation partners
    sent_partners = db.query(Message.receiver_id).filter(
        Message.sender_id == current_user.id,
        Message.is_deleted_by_sender == False
    ).distinct()
    
    received_partners = db.query(Message.sender_id).filter(
        Message.receiver_id == current_user.id,
        Message.is_deleted_by_receiver == False
    ).distinct()
    
    # Combine and get unique user IDs
    partner_ids = set()
    for partner in sent_partners:
        partner_ids.add(partner[0])
    for partner in received_partners:
        partner_ids.add(partner[0])
    
    # For each partner, get the latest message and unread count
    for partner_id in partner_ids:
        latest_message = db.query(Message).filter(
            or_(
                (Message.sender_id == current_user.id) & (Message.receiver_id == partner_id),
                (Message.receiver_id == current_user.id) & (Message.sender_id == partner_id)
            ),
            or_(
                (Message.sender_id == current_user.id) & (Message.is_deleted_by_sender == False),
                (Message.receiver_id == current_user.id) & (Message.is_deleted_by_receiver == False)
            )
        ).order_by(Message.created_at.desc()).first()
        
        if latest_message:
            try:
                decrypted_content = encryption_service.decrypt(latest_message.content_encrypted)
                preview = decrypted_content[:50] + "..." if len(decrypted_content) > 50 else decrypted_content
            except:
                preview = "[Unable to decrypt]"
            
            # Get unread count
            unread_count = db.query(Message).filter(
                Message.sender_id == partner_id,
                Message.receiver_id == current_user.id,
                Message.is_read == False,
                Message.is_deleted_by_receiver == False
            ).count()
            
            conversations.append({
                "partner_id": str(partner_id),
                "latest_message_preview": preview,
                "latest_message_time": latest_message.created_at.isoformat(),
                "unread_count": unread_count,
                "is_sender": latest_message.sender_id == current_user.id
            })
    
    # Sort by latest message time
    conversations.sort(key=lambda x: x["latest_message_time"], reverse=True)
    
    return {"conversations": conversations}