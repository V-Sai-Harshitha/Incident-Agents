from datetime import datetime
from pydantic import BaseModel


class OrderCreate(BaseModel):
    customer_name: str
    product_name: str
    quantity: int
    price: float


class OrderUpdate(BaseModel):
    customer_name: str
    product_name: str
    quantity: int
    price: float
    status: str


class OrderResponse(BaseModel):
    id: int
    customer_name: str
    product_name: str
    quantity: int
    price: float
    status: str
    created_at: datetime

    class Config:
        from_attributes = True