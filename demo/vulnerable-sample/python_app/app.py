"""Intentionally vulnerable Flask app used to test the scanner. Do not run."""
import hashlib
import pickle
import sqlite3
import subprocess

from flask import Flask, render_template_string, request

app = Flask(__name__)

DB_PASSWORD = "Winter2024!Prod#Db"


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    # SQL injection: user input concatenated into the query
    cur.execute("SELECT * FROM users WHERE id = '" + user_id + "'")
    return str(cur.fetchall())


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # Server-side template injection / XSS
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # Command injection
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/load", methods=["POST"])
def load():
    # Insecure deserialization of untrusted data
    return str(pickle.loads(request.data))


def hash_password(password):
    # Weak hashing algorithm for passwords
    return hashlib.md5(password.encode()).hexdigest()


def read_config(path):
    try:
        return open(path).read()
    except Exception:
        pass


def shipping_cost(country, weight, express, member, coupon, fragile, oversize):
    cost = 0
    if country == "US":
        cost = 5
    elif country == "CA":
        cost = 7
    elif country == "MX":
        cost = 8
    elif country == "UK":
        cost = 10
    elif country == "DE":
        cost = 11
    else:
        cost = 20
    if weight > 10:
        cost += 5
    if weight > 20:
        cost += 10
    if weight > 50:
        cost += 25
    if express:
        cost *= 2
    if member:
        cost -= 3
    if coupon == "FREESHIP":
        cost = 0
    elif coupon == "HALF":
        cost /= 2
    if fragile:
        cost += 4
    if oversize:
        cost += 15
    if cost < 0:
        cost = 0
    return cost


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")
