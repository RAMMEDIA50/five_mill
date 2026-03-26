from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import sqlite3
import bcrypt

app = Flask(__name__)
CORS(app)

# ---------- DATABASE ----------
def connect():
    return sqlite3.connect("db.sqlite3")

def init_db():
    conn = connect()
    c = conn.cursor()

    # USERS
    c.execute("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT
    )
    """)

    # MEMBERS
    c.execute("""
    CREATE TABLE IF NOT EXISTS members(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT
    )
    """)

    # CONTRIBUTIONS
    c.execute("""
    CREATE TABLE IF NOT EXISTS contributions(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        member_id INTEGER,
        amount REAL,
        week INTEGER,
        month TEXT
    )
    """)

    conn.commit()
    conn.close()

# ---------- PASSWORD SECURITY ----------
def hash_pass(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

def check_pass(password, hashed):
    return bcrypt.checkpw(password.encode(), hashed.encode())

# ---------- CREATE ADMIN AUTOMATICALLY ----------
def create_admin_if_not_exists():
    conn = connect()
    c = conn.cursor()

    c.execute("SELECT * FROM users WHERE role='admin'")
    admin = c.fetchone()

    if not admin:
        c.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                  ("admin", hash_pass("1234"), "admin"))
        conn.commit()

    conn.close()

# INIT
init_db()
create_admin_if_not_exists()

# ---------- PAGES ----------
@app.route("/")
def login_page():
    return render_template("login.html")

@app.route("/register-page")
def register_page():
    return render_template("register.html")

@app.route("/dashboard")
def dashboard():
    return render_template("index.html")

# ---------- AUTH ----------
@app.route("/register", methods=["POST"])
def register():
    data = request.json

    conn = connect()
    c = conn.cursor()

    try:
        c.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)",
                  (data["username"], hash_pass(data["password"]), "member"))
        conn.commit()
        conn.close()
        return jsonify({"status":"success"})
    except:
        conn.close()
        return jsonify({"status":"exists"})

@app.route("/login", methods=["POST"])
def login():
    data = request.json

    conn = connect()
    c = conn.cursor()

    c.execute("SELECT * FROM users WHERE username=?", (data["username"],))
    user = c.fetchone()
    conn.close()

    if user and check_pass(data["password"], user[2]):
        return jsonify({
            "status":"success",
            "role": user[3],
            "username": user[1]
        })
    else:
        return jsonify({"status":"fail"})

# ---------- MEMBERS ----------
@app.route("/members", methods=["GET"])
def get_members():
    conn = connect()
    c = conn.cursor()

    c.execute("SELECT * FROM members")
    data = c.fetchall()
    conn.close()

    return jsonify(data)

@app.route("/add-member", methods=["POST"])
def add_member():
    data = request.json

    conn = connect()
    c = conn.cursor()

    c.execute("INSERT INTO members(name) VALUES(?)",(data["name"],))
    conn.commit()
    conn.close()

    return jsonify({"msg":"added"})

@app.route("/delete-member/<int:id>", methods=["DELETE"])
def delete_member(id):
    conn = connect()
    c = conn.cursor()

    c.execute("DELETE FROM members WHERE id=?", (id,))
    conn.commit()
    conn.close()

    return jsonify({"msg":"deleted"})

# ---------- CONTRIBUTIONS ----------
@app.route("/add-contribution", methods=["POST"])
def add_contribution():
    data = request.json

    conn = connect()
    c = conn.cursor()

    c.execute("""
    INSERT INTO contributions(member_id,amount,week,month)
    VALUES(?,?,?,?)
    """,(data["member_id"],data["amount"],data["week"],data["month"]))

    conn.commit()
    conn.close()

    return jsonify({"msg":"saved"})

@app.route("/contributions", methods=["GET"])
def get_contributions():
    conn = connect()
    c = conn.cursor()

    c.execute("""
    SELECT members.name, amount, week, month, member_id
    FROM contributions
    JOIN members ON members.id = contributions.member_id
    """)

    data = c.fetchall()
    conn.close()

    return jsonify(data)

@app.route("/delete-contribution/<int:id>", methods=["DELETE"])
def delete_contribution(id):
    conn = connect()
    c = conn.cursor()

    c.execute("DELETE FROM contributions WHERE id=?", (id,))
    conn.commit()
    conn.close()

    return jsonify({"msg":"deleted"})

# ---------- CHANGE PASSWORD ----------
@app.route("/change-password", methods=["POST"])
def change_password():
    data = request.json

    conn = connect()
    c = conn.cursor()

    c.execute("SELECT * FROM users WHERE username=?", (data["username"],))
    user = c.fetchone()

    if user and check_pass(data["old_password"], user[2]):
        new_pass = hash_pass(data["new_password"])

        c.execute("UPDATE users SET password=? WHERE username=?",
                  (new_pass, data["username"]))
        conn.commit()
        conn.close()

        return jsonify({"status":"success"})
    else:
        conn.close()
        return jsonify({"status":"fail"})

# ---------- RUN ----------
if __name__ == "__main__":
    app.run(debug=True)