from app.database import SessionLocal
from app.models import User
from app.security import hash_password


def seed_users():
    db = SessionLocal()
    try:
        default_email = "manager@restaurant.com"
        existing = db.query(User).filter(User.email == default_email).first()
        if not existing:
            admin_user = User(
                email=default_email,
                password_hash=hash_password("Admin@123"),
                full_name="Restaurant Manager",
                role="restaurant_manager",
                restaurant_id="rest_01",
                is_active=True,
            )
            db.add(admin_user)
            db.commit()
    finally:
        db.close()