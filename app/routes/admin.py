from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import List, Optional
from datetime import datetime

from ..models import get_db, User, UserRole, Listing, Transaction, Message
from ..middleware.auth_middleware import require_admin
from ..utils.security import create_audit_log_entry

router = APIRouter()

class UserStatsResponse(BaseModel):
    total_users: int
    active_users: int
    users_by_role: dict
    new_users_last_30_days: int

class ListingStatsResponse(BaseModel):
    total_listings: int
    active_listings: int
    listings_by_category: dict
    listings_by_status: dict

class TransactionStatsResponse(BaseModel):
    total_transactions: int
    transactions_by_status: dict
    total_revenue: float
    disputes_open: int

class SystemLogsResponse(BaseModel):
    logs: List[dict]
    total_count: int

@router.get("/users/stats", response_model=UserStatsResponse)
async def get_user_statistics(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Get comprehensive user statistics (admin only)."""
    from datetime import timedelta
    
    total_users = db.query(User).count()
    active_users = db.query(User).filter(User.is_active == True).count()
    
    # Users by role
    users_by_role = {}
    for role in [r.value for r in UserRole]:
        count = db.query(User).filter(User.role == role).count()
        users_by_role[role] = count
    
    # New users in last 30 days
    thirty_days_ago = datetime.utcnow() - timedelta(days=30)
    new_users_last_30_days = db.query(User).filter(
        User.created_at >= thirty_days_ago
    ).count()
    
    return {
        "total_users": total_users,
        "active_users": active_users,
        "users_by_role": users_by_role,
        "new_users_last_30_days": new_users_last_30_days
    }

@router.get("/listings/stats", response_model=ListingStatsResponse)
async def get_listing_statistics(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Get comprehensive listing statistics (admin only)."""
    total_listings = db.query(Listing).count()
    active_listings = db.query(Listing).filter(
        Listing.is_active == True,
        Listing.status == "active"
    ).count()
    
    # Listings by category
    listings_by_category = {}
    categories = db.query(Listing.category).distinct().all()
    for category in categories:
        if category[0]:
            count = db.query(Listing).filter(Listing.category == category[0]).count()
            listings_by_category[category[0]] = count
    
    # Listings by status
    listings_by_status = {}
    for status in ["draft", "active", "sold", "expired", "suspended"]:
        count = db.query(Listing).filter(Listing.status == status).count()
        listings_by_status[status] = count
    
    return {
        "total_listings": total_listings,
        "active_listings": active_listings,
        "listings_by_category": listings_by_category,
        "listings_by_status": listings_by_status
    }

@router.get("/transactions/stats", response_model=TransactionStatsResponse)
async def get_transaction_statistics(
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Get comprehensive transaction statistics (admin only)."""
    from .transactions import TransactionStatus
    
    total_transactions = db.query(Transaction).count()
    
    # Transactions by status
    transactions_by_status = {}
    for status in [s.value for s in TransactionStatus]:
        count = db.query(Transaction).filter(Transaction.status == status).count()
        transactions_by_status[status] = count
    
    # Total revenue (completed transactions)
    total_revenue = db.query(func.sum(Transaction.total_amount)).filter(
        Transaction.status == TransactionStatus.COMPLETED.value
    ).scalar() or 0
    
    # Open disputes
    disputes_open = db.query(Transaction).filter(
        Transaction.is_disputed == True,
        Transaction.status == TransactionStatus.DISPUTED.value
    ).count()
    
    return {
        "total_transactions": total_transactions,
        "transactions_by_status": transactions_by_status,
        "total_revenue": float(total_revenue),
        "disputes_open": disputes_open
    }

@router.get("/users", response_model=dict)
async def list_users(
    role: Optional[str] = Query(None),
    is_active: Optional[bool] = Query(None),
    search: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """List all users with filtering (admin only)."""
    query = db.query(User)
    
    if role:
        query = query.filter(User.role == role)
    
    if is_active is not None:
        query = query.filter(User.is_active == is_active)
    
    if search:
        query = query.filter(
            (User.username.ilike(f"%{search}%")) |
            (User.email.ilike(f"%{search}%"))
        )
    
    total = query.count()
    users = query.offset((page - 1) * per_page).limit(per_page).all()
    
    user_list = []
    for user in users:
        user_list.append({
            "id": str(user.id),
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "is_active": user.is_active,
            "is_verified": user.is_verified,
            "created_at": user.created_at.isoformat(),
            "failed_login_attempts": user.failed_login_attempts,
            "locked_until": user.locked_until.isoformat() if user.locked_until else None
        })
    
    return {
        "users": user_list,
        "pagination": {
            "total": total,
            "page": page,
            "per_page": per_page,
            "total_pages": -(-total // per_page)
        }
    }

@router.delete("/users/{user_id}", response_model=dict)
async def delete_user(
    user_id: str,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Delete a user account (admin only)."""
    from sqlalchemy import or_
    
    try:
        user_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid user ID format")
    
    # Prevent self-deletion
    if str(user_uuid) == str(current_user.id):
        raise HTTPException(status_code=400, detail="Cannot delete your own admin account")
    
    user = db.query(User).filter(User.id == user_uuid).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    # Check if user has active listings or transactions
    active_listings = db.query(Listing).filter(
        Listing.seller_id == user_uuid,
        Listing.is_active == True
    ).count()
    
    if active_listings > 0:
        raise HTTPException(
            status_code=400,
            detail=f"User has {active_listings} active listings. Deactivate them first."
        )
    
    # Soft delete by deactivating
    user.is_active = False
    db.commit()
    
    # Create audit log
    audit_log = create_audit_log_entry(
        action="USER_DELETED",
        user_id=str(current_user.id),
        resource_id=user_id,
        resource_type="user",
        details={"username": user.username, "email": user.email}
    )
    
    return {
        "message": "User account deactivated successfully",
        "audit_log": audit_log
    }

@router.get("/system/logs", response_model=SystemLogsResponse)
async def get_system_logs(
    log_level: Optional[str] = Query(None, enum=["info", "warning", "error", "critical"]),
    action_type: Optional[str] = Query(None),
    user_id: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_admin)
):
    """Get system audit logs (admin only)."""
    # In production, this would query a proper logging system
    # For now, returning sample log structure
    
    sample_logs = [
        {
            "timestamp": datetime.utcnow().isoformat(),
            "level": "info",
            "action": "USER_LOGIN",
            "user_id": "sample-user-id",
            "ip_address": "192.168.1.1",
            "details": {"success": True}
        }
    ]
    
    return {
        "logs": sample_logs,
        "total_count": len(sample_logs)
    }

@router.post("/system/maintenance", response_model=dict)
async def toggle_maintenance_mode(
    enabled: bool,
    reason: Optional[str] = None,
    current_user: User = Depends(require_admin)
):
    """Enable/disable maintenance mode (admin only)."""
    # In production, this would update a configuration flag
    # that middleware would check before processing requests
    
    status = "enabled" if enabled else "disabled"
    
    audit_log = create_audit_log_entry(
        action=f"MAINTENANCE_{status.upper()}",
        user_id=str(current_user.id),
        resource_type="system",
        details={"enabled": enabled, "reason": reason}
    )
    
    return {
        "message": f"Maintenance mode {status}",
        "audit_log": audit_log
    }

@router.get("/security/report", response_model=dict)
async def get_security_report(
    current_user: User = Depends(require_admin)
):
    """Get security metrics and reports."""
    # Aggregate security-related statistics
    
    security_metrics = {
        "total_failed_logins_24h": 0,  # Would query auth logs
        "blocked_ips_count": 0,        # Would query rate limiter logs
        "active_suspicious_activity": 0,  # Would query suspicious activity logs
        "unverified_users": 0,         # Would count unverified users
        "recent_disputes": 0,          # Would count recent disputes
        "security_headers_enabled": True,
        "encryption_enabled": True,
        "rate_limiting_active": True
    }
    
    return {
        "report_generated_at": datetime.utcnow().isoformat(),
        "metrics": security_metrics,
        "recommendations": [
            "Review failed login attempts",
            "Monitor active disputes",
            "Check for suspicious listings"
        ]
    }