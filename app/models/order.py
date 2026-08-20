from sqlalchemy import Column, Integer, String, Float, DateTime
from sqlalchemy.sql import func

from app.core.database import Base


class Order(Base):
    __tablename__ = "orders"

    id = Column(Integer, primary_key=True, index=True)

    customer_name = Column(String(100), nullable=False)

    product_name = Column(String(100), nullable=False)

    quantity = Column(Integer, nullable=False)

    price = Column(Float, nullable=False)

    status = Column(String(30), default="Pending")

    created_at = Column(DateTime(timezone=True), server_default=func.now())