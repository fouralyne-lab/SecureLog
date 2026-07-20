# 🔐 SecureLog

SecureLog is a personal cybersecurity project developed to simulate and monitor user authentication activity. The application records login attempts, detects suspicious behavior such as brute-force attacks, and provides a web-based security dashboard for monitoring authentication events.

This project was created to strengthen my backend development and cybersecurity skills while building a professional portfolio.

---

# Features

* User registration
* Secure authentication using **bcrypt** password hashing
* Login attempt logging
* Brute-force attack detection
* Automatic IP blocking after multiple failed login attempts
* Detection of suspicious authentication anomalies
* Top attacking IP addresses
* Recent security events history
* Security dashboard built with Bootstrap
* REST API using Flask

---

# Technologies

* Python
* Flask
* SQLite
* bcrypt
* HTML5
* Bootstrap 5

---

# Project Structure

```text
SecureLog/

│── app.py
│── database.py
│── seed.py
│── requirements.txt
│── README.md
│── securelog.db

├── templates/
│     home.html
│     login.html
│     register.html
│     dashboard.html

└── static/
      style.css
```

---

# Installation

Clone the repository:

```bash
git clone https://github.com/your-username/SecureLog.git
```

Install the required packages:

```bash
pip install -r requirements.txt
```

Run the application:

```bash
python app.py
```

Open your browser:

```
http://127.0.0.1:5000
```

---

# API Endpoints

| Endpoint          | Method | Description                      |
| ----------------- | ------ | -------------------------------- |
| /register         | POST   | Register a new user              |
| /login            | POST   | User authentication              |
| /users            | GET    | Display all users                |
| /logs             | GET    | Display login logs               |
| /security/report  | GET    | Show suspicious IP addresses     |
| /security/top_ips | GET    | Display the top attacking IPs    |
| /security/anomaly | GET    | Detect suspicious login behavior |
| /dashboard        | GET    | Security monitoring dashboard    |

---

# Learning Objectives

This project allowed me to gain practical experience with:

* REST API development using Flask
* SQLite database management
* Password hashing with bcrypt
* Authentication systems
* Login monitoring and event logging
* Basic intrusion detection concepts
* SQL queries and data analysis
* Bootstrap-based web interfaces

---

# About Me

**Lyne Foura**

Computer Science Student (L3 ACAD)

Faculty of Computer Science

Université des Sciences et de la Technologie Houari Boumediene (USTHB)

Interested in:

* Cybersecurity
* Network Security
* Backend Development
* Artificial Intelligence

This project is part of my personal portfolio and reflects my practical learning in cybersecurity and secure software development.

---

# Future Improvements

* JWT Authentication
* Docker deployment
* Role-based access control
* Email verification
* Charts and analytics
* Export reports (PDF/CSV)
* PostgreSQL support
* Cloud deployment
* Unit and integration tests

---

# License

This project was developed for educational and portfolio purposes.
