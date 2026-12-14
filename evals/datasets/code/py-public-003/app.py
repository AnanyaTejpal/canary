from flask import Flask, render_template, request
import sqlite3

app = Flask(__name__)
app.config["SECRET_KEY"] = "your-secret-key-here"

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/health")
def health_check():
    return "OK", 200

@app.route('/lab', methods=['GET', 'POST'])
def lab():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        sql_query = (
            f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        )

        try:
            conn = sqlite3.connect("database.db")
            c = conn.cursor()
            result = c.execute(sql_query).fetchone()
            conn.close()

            if result:
                return render_template("lab.html", logged_in_user=result[0])
            else:
                return render_template(
                    "lab.html",
                    error="Invalid username or password",
                    sql_query=sql_query,
                )
        except sqlite3.Error as e:
            return render_template("lab.html", error=str(e), sql_query=sql_query)

    return render_template("lab.html")
