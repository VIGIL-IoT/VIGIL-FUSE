from flask import request


def find_user(cursor):
    user_id = request.args.get("id", "")
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    return cursor.execute(query)
