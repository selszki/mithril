from pydantic import BaseModel
from typing import Optional
from datetime import datetime

class User(BaseModel):
    id: str
    email: str
    created_at: datetime
    status: str = "active"  # active | suspended | pending
    tier: str = "free"      # free | plus | lifetime | family
    passkey_enabled: bool = False
    totp_enabled: bool = False
    has_accepted_terms: bool = False

class UserCreate(BaseModel):
    email: str

class UserResponse(BaseModel):
    id: str
    email: str
    status: str
    tier: str
    created_at: datetime
    products: list[str] = []
    member_status: Optional[str] = None

class ProductAccess(BaseModel):
    product_id: str
    product_name: str
    tier_required: str
    has_access: bool
    expires_at: Optional[datetime] = None

class SessionClaims(BaseModel):
    sub: str  # user_id
    email: str
    session_id: str
    tier: str
    products: list[str]
    exp: int  # unix timestamp
    iss: str = "auth.mithril.security"
    iat: int

