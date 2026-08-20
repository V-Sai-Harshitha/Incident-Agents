from sqlalchemy.orm import Session
from sqlalchemy import text
from app.models.order import Order
from app.schemas.order import OrderCreate, OrderUpdate
from app.core.logger import logger


def get_orders(db: Session):
    logger.info("Fetching all orders")

    return db.query(Order).all()


def get_order(db: Session, order_id: int):

    logger.info(
        "Fetching order",
        extra={
            "order_id": order_id
        }
    )

    return db.query(Order).filter(Order.id == order_id).first()


def create_order(db: Session, order: OrderCreate):

    logger.info(
        "Creating Order",
        extra={
            "customer": order.customer_name,
            "product": order.product_name,
            "quantity": order.quantity,
            "price": order.price
        }
    )

    try:
        
        data = order.model_dump()
       
        # Intentional bug injection for testing

        # result = 100 / 0

        # print(data["email"])

        # customer = data.get("customer_name")

        # customer.non_existing_method()

        
        # result = data["quantity"] + "10"

        # Intentional bug injection for testing
        
        db_order = Order(**data)
        db.add(db_order)
        
        #databse incident
        # db.execute(
        #     text(
        #         "SELECT * FROM jimmy"
        #     )
        # )
        #database incident

        db.commit()
        db.refresh(db_order)

    except Exception:
        db.rollback()
        logger.exception(
            "Failed to create order",
            extra={
                "customer": order.customer_name,
                "product": order.product_name,
                "quantity": order.quantity,
                "price": order.price
            }
        )
        raise

    logger.info(
        "Order Created Successfully",
        extra={
            "order_id": db_order.id,
            "customer": db_order.customer_name
        }
    )

    return db_order


def update_order(db: Session, order_id: int, order: OrderUpdate):

    logger.info(
        "Updating Order",
        extra={
            "order_id": order_id
        }
    )

    db_order = db.query(Order).filter(Order.id == order_id).first()

    if not db_order:

        logger.warning(
            "Order Not Found",
            extra={
                "order_id": order_id
            }
        )

        return None

    update_data = order.model_dump(exclude_unset=True)

    for key, value in update_data.items():
        setattr(db_order, key, value)

    try:
        db.commit()
        db.refresh(db_order)
    except Exception:
        db.rollback()
        logger.exception(
            "Failed to update order",
            extra={
                "order_id": order_id,
                **update_data
            }
        )
        raise

    logger.info(
        "Order Updated Successfully",
        extra={
            "order_id": db_order.id
        }
    )

    return db_order


def delete_order(db: Session, order_id: int):

    logger.info(
        "Deleting Order",
        extra={
            "order_id": order_id
        }
    )

    db_order = db.query(Order).filter(Order.id == order_id).first()

    if not db_order:

        logger.warning(
            "Order Not Found",
            extra={
                "order_id": order_id
            }
        )

        return None

    try:
        db.delete(db_order)
        db.commit()
    except Exception:
        db.rollback()
        logger.exception(
            "Failed to delete order",
            extra={
                "order_id": order_id
            }
        )
        raise

    logger.info(
        "Order Deleted Successfully",
        extra={
            "order_id": order_id
        }
    )

    return db_order