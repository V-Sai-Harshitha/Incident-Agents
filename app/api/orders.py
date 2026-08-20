from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.schemas.order import OrderCreate, OrderUpdate, OrderResponse
from app.services.order_service import (
    create_order,
    get_orders,
    get_order,
    update_order,
    delete_order,
)

router = APIRouter(
    prefix="/orders",
    tags=["Orders"]
)


@router.get("/", response_model=list[OrderResponse])
def read_orders(db: Session = Depends(get_db)):
    return get_orders(db)


@router.get("/{order_id}", response_model=OrderResponse)
def read_order(order_id: int, db: Session = Depends(get_db)):

    order = get_order(db, order_id)

    if not order:
        raise HTTPException(
            status_code=404,
            detail="Order not found"
        )

    return order


@router.post("/", response_model=OrderResponse)
def create_new_order(
    order: OrderCreate,
    db: Session = Depends(get_db)
):
    return create_order(db, order)


@router.put("/{order_id}", response_model=OrderResponse)
def update_existing_order(
    order_id: int,
    order: OrderUpdate,
    db: Session = Depends(get_db)
):

    updated_order = update_order(db, order_id, order)

    if not updated_order:
        raise HTTPException(
            status_code=404,
            detail="Order not found"
        )

    return updated_order


@router.delete("/{order_id}")
def remove_order(
    order_id: int,
    db: Session = Depends(get_db)
):

    deleted_order = delete_order(db, order_id)

    if not deleted_order:
        raise HTTPException(
            status_code=404,
            detail="Order not found"
        )

    return {
        "message": "Order deleted successfully"
    }