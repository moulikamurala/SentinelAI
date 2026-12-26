import os
import secrets
from werkzeug.security import generate_password_hash

username = input("Create admin username: ").strip()
password = input("Create admin password: ")

if not username or len(password) < 8:
    print("Username is required and password must have at least 8 characters.")
    raise SystemExit

secret_key = secrets.token_hex(32)
password_hash = generate_password_hash(password)

new_values = {
    "FLASK_SECRET_KEY": secret_key,
    "ADMIN_USERNAME": username,
    "ADMIN_PASSWORD_HASH": password_hash
}

env_file = ".env"
existing_lines = []

if os.path.exists(env_file):
    with open(env_file, "r", encoding="utf-8") as file:
        existing_lines = file.readlines()

existing_lines = [
    line for line in existing_lines
    if not any(line.startswith(key + "=") for key in new_values)
]

with open(env_file, "w", encoding="utf-8") as file:
    file.writelines(existing_lines)
    for key, value in new_values.items():
        file.write(f"{key}={value}\n")

print("Login credentials securely saved in .env")