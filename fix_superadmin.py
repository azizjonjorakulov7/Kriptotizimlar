from app import app, db, User
from flask_bcrypt import Bcrypt

bcrypt = Bcrypt()

with app.app_context():
    # Sizning superadmin usernamingizni shu yerga yozing
    username = "superadmin"   # ← o‘z usernamingizni yozing

    user = User.query.filter_by(username=username).first()
    if user:
        user.role = "superadmin"
        db.session.commit()
        print(f"✅ {username} roli 'superadmin' ga o‘zgartirildi.")
    else:
        print(f"❌ {username} topilmadi. Boshqa username bilan qayta urining.")