from flask import Flask, jsonify, request, render_template, redirect, url_for
import sqlite3
import bcrypt
from datetime import datetime

app = Flask(__name__)

@app.route("/")
def home():
    return render_template("home.html")


@app.route("/users")
def users():

    connection = sqlite3.connect("securelog.db")
    cursor = connection.cursor()

    cursor.execute("SELECT id, username FROM users")
    rows = cursor.fetchall()

    connection.close()

    result = []

    for row in rows:
        result.append({
            "id": row[0],
            "username": row[1]
        })

    return jsonify(result)


@app.route("/logs")
def logs():

    connection = sqlite3.connect("securelog.db")
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM logs")
    rows = cursor.fetchall()

    connection.close()

    result = []

    for row in rows:
        result.append({
            "id": row[0],
            "user_id": row[1],
            "ip": row[2],
            "status": row[3],
            "timestamp": row[4]
        })

    return jsonify(result)


@app.route("/register", methods=["POST"])
def register():

    if request.is_json:
     data = request.get_json()
     username = data.get("username")
     password = data.get("password")
    else:
     username = request.form.get("username")
     password = request.form.get("password")

    hashed_password = bcrypt.hashpw(
        password.encode(),
        bcrypt.gensalt()
    ).decode()

    connection = sqlite3.connect("securelog.db")
    cursor = connection.cursor()

    cursor.execute(
        "SELECT id FROM users WHERE username = ?",
        (username,)
    )

    existing_user = cursor.fetchone()

    if existing_user:
        connection.close()

        return jsonify({
            "message": "Username already exists"
        }), 409

    cursor.execute("""
        INSERT INTO users (username, password)
        VALUES (?, ?)
    """, (
        username,
        hashed_password
    ))

    connection.commit()
    connection.close()

    if request.is_json:
     return jsonify({
        "message": "User created successfully",
        "username": username
    }), 201

    return redirect(url_for("login_page"))


@app.route("/login", methods=["POST"])
def login():

  if request.is_json:
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")
  else:
    username = request.form.get("username")
    password = request.form.get("password")

    ip = request.remote_addr

    connection = sqlite3.connect("securelog.db")
    cursor = connection.cursor()

    # Vérifier si l'IP est bloquée
    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE ip = ?
        AND status = 'FAILED_LOGIN'
    """, (ip,))

    failed_attempts = cursor.fetchone()[0]

    if failed_attempts >= 3:
        connection.close()

        return jsonify({
            "message": "IP blocked",
            "ip": ip,
            "failed_attempts": failed_attempts
        }), 403

    # Vérifier username + password
    cursor.execute(
        "SELECT id, password FROM users WHERE username = ?",
        (username,)
    )

    user = cursor.fetchone()

    if user and bcrypt.checkpw(
        password.encode(),
        user[1].encode()
    ):
        user_id = user[0]
        status = "SUCCESS_LOGIN"
    else:
        user_id = None
        status = "FAILED_LOGIN"

    # Ajouter le log
    cursor.execute("""
        INSERT INTO logs (user_id, ip, status, timestamp)
        VALUES (?, ?, ?, ?)
    """, (
        user_id,
        ip,
        status,
        datetime.now().isoformat()
    ))

    connection.commit()
    connection.close()

    if request.is_json:

     return jsonify({
        "username": username,
        "ip": ip,
        "status": status
    })

    if status == "SUCCESS_LOGIN":
     return redirect(url_for("dashboard"))
    else:
     return """
    <h2>Login Failed</h2>
    <p>Invalid username or password.</p>
    <a href="/login-page">Try Again</a>
    """

@app.route("/security/report")
def security_report():

    connection = sqlite3.connect("securelog.db")
    cursor = connection.cursor()

    cursor.execute("""
        SELECT ip, COUNT(*)
        FROM logs
        WHERE status = 'FAILED_LOGIN'
        GROUP BY ip
        HAVING COUNT(*) >= 3
    """)

    rows = cursor.fetchall()

    connection.close()

    result = []

    for row in rows:
        result.append({
            "ip": row[0],
            "failed_attempts": row[1]
        })

    return jsonify(result)


@app.route("/security/dashboard")
def security_dashboard():

    connection = sqlite3.connect("securelog.db")
    cursor = connection.cursor()

    cursor.execute("SELECT COUNT(*) FROM logs")
    total_logs = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE status = 'SUCCESS_LOGIN'
    """)
    success_logins = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE status = 'FAILED_LOGIN'
    """)
    failed_logins = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM (
            SELECT ip
            FROM logs
            WHERE status = 'FAILED_LOGIN'
            GROUP BY ip
            HAVING COUNT(*) >= 3
        )
    """)

    suspicious_ips = cursor.fetchone()[0]

    connection.close()

    return jsonify({
        "total_logs": total_logs,
        "success_logins": success_logins,
        "failed_logins": failed_logins,
        "suspicious_ips": suspicious_ips
    })


@app.route("/security/top_ips")
def top_ips():

    connection = sqlite3.connect("securelog.db")
    cursor = connection.cursor()

    cursor.execute("""
        SELECT ip, COUNT(*) AS failed_attempts
        FROM logs
        WHERE status = 'FAILED_LOGIN'
        GROUP BY ip
        ORDER BY failed_attempts DESC
        LIMIT 5
    """)

    rows = cursor.fetchall()

    connection.close()

    result = []

    for row in rows:
        result.append({
            "ip": row[0],
            "failed_attempts": row[1]
        })

    return jsonify(result)


@app.route("/security/anomaly")
def anomaly():

    connection = sqlite3.connect("securelog.db")
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            ip,
            SUM(CASE WHEN status = 'FAILED_LOGIN'
                     THEN 1 ELSE 0 END) AS failed_count,
            SUM(CASE WHEN status = 'SUCCESS_LOGIN'
                     THEN 1 ELSE 0 END) AS success_count
        FROM logs
        GROUP BY ip
        HAVING failed_count >= 3
        AND success_count >= 1
    """)

    rows = cursor.fetchall()

    connection.close()

    result = []

    for row in rows:
        result.append({
            "ip": row[0],
            "failed_count": row[1],
            "success_count": row[2]
        })

    return jsonify(result)


@app.route("/dashboard")
def dashboard():

    connection = sqlite3.connect("securelog.db")
    cursor = connection.cursor()

    # Statistiques générales
    cursor.execute("SELECT COUNT(*) FROM logs")
    total_logs = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE status = 'SUCCESS_LOGIN'
    """)
    success_logins = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM logs
        WHERE status = 'FAILED_LOGIN'
    """)
    failed_logins = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM (
            SELECT ip
            FROM logs
            WHERE status = 'FAILED_LOGIN'
            GROUP BY ip
            HAVING COUNT(*) >= 3
        )
    """)
    suspicious_ips = cursor.fetchone()[0]

    # Top 5 IP attaquantes
    cursor.execute("""
        SELECT ip, COUNT(*) AS failed_attempts
        FROM logs
        WHERE status = 'FAILED_LOGIN'
        GROUP BY ip
        ORDER BY failed_attempts DESC
        LIMIT 5
    """)
    top_ips = cursor.fetchall()

    # Détection d'anomalies
    cursor.execute("""
        SELECT
            ip,
            SUM(CASE WHEN status = 'FAILED_LOGIN'
                     THEN 1 ELSE 0 END) AS failed_count,
            SUM(CASE WHEN status = 'SUCCESS_LOGIN'
                     THEN 1 ELSE 0 END) AS success_count
        FROM logs
        GROUP BY ip
        HAVING failed_count >= 3
        AND success_count >= 1
    """)
    anomalies = cursor.fetchall()

    # 10 derniers événements de sécurité
    cursor.execute("""
        SELECT ip, status, timestamp
        FROM logs
        ORDER BY timestamp DESC
        LIMIT 10
    """)
    recent_logs = cursor.fetchall()

    connection.close()

    return render_template(
        "dashboard.html",
        total_logs=total_logs,
        success_logins=success_logins,
        failed_logins=failed_logins,
        suspicious_ips=suspicious_ips,
        top_ips=top_ips,
        anomalies=anomalies,
        recent_logs=recent_logs
    )
    return render_template(
        "dashboard.html",
        total_logs=total_logs,
        success_logins=success_logins,
        failed_logins=failed_logins,
        suspicious_ips=suspicious_ips,
        top_ips=top_ips,
        anomalies=anomalies
    )

@app.route("/login-page")
def login_page():
    return render_template("login.html")

@app.route("/register-page")
def register_page():
    return render_template("register.html")
if __name__ == "__main__":
    app.run(debug=True)