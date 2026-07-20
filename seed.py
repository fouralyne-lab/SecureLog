import sqlite3

connection = sqlite3.connect("securelog.db")
cursor = connection.cursor()

cursor.execute("""
INSERT INTO users (username, password)
VALUES (?, ?)
""", ("admin", "admin123"))

cursor.execute("""
INSERT INTO users (username, password)
VALUES (?, ?)
""", ("lyne", "lyne123"))

cursor.execute("""
INSERT INTO users (username, password)
VALUES (?, ?)
""", ("lydia", "lydia123"))

cursor.execute("""
INSERT INTO users (username, password)
VALUES (?, ?)
""", ("guest", "guest123"))

connection.commit()
connection.close()

print("Users added successfully!")