from flask import request


def find_user(cursor):
    user_id = request.args.get("id", "")
    return cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
