from fastapi import FastAPI, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
import time

from .models import Base, engine, get_db
from .routes import auth_router, listings_router, messages_router, transactions_router, users_router, admin_router
from .middleware.auth_middleware import auth_middleware
from .middleware.rate_limiter import rate_limiter
from .config import settings
from .utils.security import add_security_headers

# Create database tables
Base.metadata.create_all(bind=engine)

def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        description="Secure P2P Marketplace Platform with built-in security features",
        version="1.0.0",
        docs_url="/docs" if settings.debug else None,
        redoc_url="/redoc" if settings.debug else None,
    )
    
    # CORS middleware
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=["X-Total-Count", "X-Rate-Limit", "X-Rate-Limit-Remaining"],
    )
    
    # Trusted host middleware
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["*"])  # Configure for production
    
    # Add security headers to all responses
    @app.middleware("http")
    async def add_security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        return add_security_headers(response)
    
    # Rate limiting middleware
    app.middleware("http")(rate_limiter)
    
    # Request timing middleware
    @app.middleware("http")
    async def add_process_time_header(request: Request, call_next):
        start_time = time.time()
        response = await call_next(request)
        process_time = time.time() - start_time
        response.headers["X-Process-Time"] = str(process_time)
        return response
    
    # Include routers
    app.include_router(auth_router, prefix="/api/v1/auth", tags=["Authentication"])
    app.include_router(users_router, prefix="/api/v1/users", tags=["Users"], dependencies=[Depends(auth_middleware)])
    app.include_router(listings_router, prefix="/api/v1/listings", tags=["Listings"], dependencies=[Depends(auth_middleware)])
    app.include_router(messages_router, prefix="/api/v1/messages", tags=["Messages"], dependencies=[Depends(auth_middleware)])
    app.include_router(transactions_router, prefix="/api/v1/transactions", tags=["Transactions"], dependencies=[Depends(auth_middleware)])
    app.include_router(admin_router, prefix="/api/v1/admin", tags=["Admin"], dependencies=[Depends(auth_middleware)])
    
    @app.get("/")
    async def root():
        return {"message": "P2P Marketplace API", "version": "1.0.0", "security": "enabled"}
    
    @app.get("/health")
    async def health_check(db: Session = Depends(get_db)):
        try:
            db.execute("SELECT 1")
            return {"status": "healthy", "database": "connected"}
        except Exception as e:
            return JSONResponse(
                status_code=503,
                content={"status": "unhealthy", "database": "disconnected", "error": str(e)}
            )
    
    @app.get("/api/v1/security-headers")
    async def get_security_headers():
        """Endpoint to verify security headers are being applied."""
        return {"security_headers": "enabled", "hsts": True, "csp": True, "x_frame_options": True}
    
    return app

app = create_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)