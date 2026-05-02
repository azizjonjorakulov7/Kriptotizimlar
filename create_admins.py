from app import app, db, User
from flask_bcrypt import Bcrypt

bcrypt = Bcrypt()

with app.app_context():
    # Superadmin yaratish
    if not User.query.filter_by(username="superadmin").first():
        hashed = bcrypt.generate_password_hash("Super123!").decode('utf-8')
        superadmin = User(username="superadmin", password=hashed, role="superadmin")
        db.session.add(superadmin)
        db.session.commit()
        print("✅ Superadmin yaratildi: superadmin / Super123!")
    else:
        print("ℹ️ Superadmin mavjud.")

    # Admin yaratish
    if not User.query.filter_by(username="admin").first():
        hashed = bcrypt.generate_password_hash("Admin123!").decode('utf-8')
        admin = User(username="admin", password=hashed, role="admin")
        db.session.add(admin)
        db.session.commit()
        print("✅ Admin yaratildi: admin / Admin123!")
    else:
        print("ℹ️ Admin mavjud.")