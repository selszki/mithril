from pydantic import BaseModel
from typing import Optional

class AlertCreateRequest(BaseModel):
    product: str
    source: str
    severity: str
    title: str
    description: str
    signature: Optional[str] = None
    raw: dict = {}
    tags: list[str] = []

class RuleCreateRequest(BaseModel):
    name: str
    description: str = ""
    conditions: list[dict]
    condition_logic: str = "AND"
    severity: str
    action: str = "CREATE_LINKED_ALERT"

class ChannelConfig(BaseModel):
    channel: str
    address: str
    severity_filter: list[str] = []
    product_filter: list[str] = []
