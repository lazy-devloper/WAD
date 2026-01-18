from fastapi import Request, HTTPException, status
from starlette.middleware.base import BaseHTTPMiddleware
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, Tuple
import time
import hashlib

from ..config import settings

class RateLimiter:
    def __init__(self):
        # In production, use Redis instead of in-memory storage
        self.requests: Dict[str, list] = defaultdict(list)
        self.blocked_ips: Dict[str, datetime] = defaultdict()
        
        # Configuration
        self.rate_limit = settings.rate_limit_per_minute  # requests per minute
        self.time_window = 60  # seconds
        self.block_duration = 300  # 5 minutes block after repeated violations
    
    def _get_client_identifier(self, request: Request) -> str:
        """Get unique identifier for rate limiting (IP + User ID if authenticated)."""
        client_ip = self._get_client_ip(request)
        
        # Add user ID to identifier if authenticated
        user_id = ""
        if hasattr(request.state, 'current_user') and request.state.current_user:
            user_id = f":{request.state.current_user.id}"
        
        return f"{client_ip}{user_id}"
    
    def _get_client_ip(self, request: Request) -> str:
        """Extract client IP address considering proxies."""
        x_forwarded_for = request.headers.get("X-Forwarded-For")
        if x_forwarded_for:
            ip = x_forwarded_for.split(",")[0].strip()
        else:
            ip = request.client.host if request.client else "unknown"
        return ip
    
    def _is_ip_blocked(self, client_ip: str) -> bool:
        """Check if IP is currently blocked."""
        if client_ip in self.blocked_ips:
            blocked_until = self.blocked_ips[client_ip]
            if datetime.utcnow() < blocked_until:
                return True
            else:
                del self.blocked_ips[client_ip]
        return False
    
    def _block_ip(self, client_ip: str):
        """Block an IP address temporarily."""
        self.blocked_ips[client_ip] = datetime.utcnow() + timedelta(seconds=self.block_duration)
    
    def _cleanup_old_requests(self, client_id: str):
        """Remove requests older than the time window."""
        current_time = time.time()
        cutoff_time = current_time - self.time_window
        
        self.requests[client_id] = [
            req_time for req_time in self.requests[client_id] 
            if req_time > cutoff_time
        ]
    
    def _check_rate_limit(self, client_id: str) -> Tuple[bool, int]:
        """
        Check if request is within rate limit.
        Returns (is_allowed, retry_after_seconds)
        """
        current_time = time.time()
        
        # Cleanup old requests
        self._cleanup_old_requests(client_id)
        
        request_times = self.requests[client_id]
        
        # Check if limit exceeded
        if len(request_times) >= self.rate_limit:
            oldest_request = request_times[0]
            time_until_next_request = (oldest_request + self.time_window) - current_time
            return False, int(max(0, time_until_next_request))
        
        return True, 0
    
    def _record_request(self, client_id: str):
        """Record a new request timestamp."""
        current_time = time.time()
        self.requests[client_id].append(current_time)
    
    def is_suspicious_request(self, request: Request) -> bool:
        """Detect suspicious patterns that might indicate an attack."""
        suspicious_patterns = [
            "../",  # Directory traversal
            "<script",  # XSS attempt
            "' OR '1'='1",  # SQL injection
            "UNION SELECT",  # SQL injection
            "eval(",  # Code injection
            "javascript:",  # XSS
            "onerror=",  # XSS
        ]
        
        # Check URL path
        url_path = request.url.path.lower()
        for pattern in suspicious_patterns:
            if pattern.lower() in url_path:
                return True
        
        # Check query parameters
        for key, value in request.query_params.items():
            combined = (key + value).lower()
            for pattern in suspicious_patterns:
                if pattern.lower() in combined:
                    return True
        
        # Check headers
        for header_name, header_value in request.headers.items():
            combined = (header_name + (header_value or "")).lower()
            for pattern in suspicious_patterns:
                if pattern.lower() in combined:
                    return True
        
        return False

rate_limiter_instance = RateLimiter()

async def rate_limiter(request: Request, call_next):
    """
    Rate limiting middleware that protects against DoS attacks.
    """
    client_ip = rate_limiter_instance._get_client_ip(request)
    
    # Check if IP is blocked
    if rate_limiter_instance._is_ip_blocked(client_ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="IP address temporarily blocked due to suspicious activity"
        )
    
    # Detect suspicious requests
    if rate_limiter_instance.is_suspicious_request(request):
        # Log suspicious activity
        print(f"Suspicious request detected from {client_ip}: {request.url}")
        
        # Optionally block immediately for severe threats
        rate_limiter_instance._block_ip(client_ip)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Suspicious request detected and blocked"
        )
    
    # Apply rate limiting
    client_id = rate_limiter_instance._get_client_identifier(request)
    is_allowed, retry_after = rate_limiter_instance._check_rate_limit(client_id)
    
    if not is_allowed:
        # Log potential abuse
        print(f"Rate limit exceeded for {client_id}. Retry after {retry_after}s")
        
        # Block IP if violations are frequent
        if len(rate_limiter_instance.requests[client_id]) > rate_limiter_instance.rate_limit * 2:
            rate_limiter_instance._block_ip(client_ip)
        
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)}
        )
    
    # Record successful request
    rate_limiter_instance._record_request(client_id)
    
    # Process request
    response = await call_next(request)
    
    # Add rate limit headers to response
    response.headers["X-Rate-Limit"] = str(rate_limiter_instance.rate_limit)
    response.headers["X-Rate-Limit-Remaining"] = str(
        rate_limiter_instance.rate_limit - len(rate_limiter_instance.requests[client_id])
    )
    response.headers["X-Rate-Limit-Reset"] = str(
        int(time.time() + (60 - (time.time() % 60)))
    )
    
    return response