import bcrypt

password = "admin123"

hashed = b"$2b$12$p.DzNRx9ZO6Y/Nyv7GVvG.4dP8c43n04MMiy9kHbRM17THYLCvKlu"

if bcrypt.checkpw(password.encode(), hashed):
    print("Correct password")
else:
    print("Wrong password")