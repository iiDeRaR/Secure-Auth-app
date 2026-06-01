import pyotp
from flask import jsonify
from flask_jwt_extended import get_jwt, jwt_required
from functools import wraps

# RBAC implementation for exactly 3 roles: Admin, Manager, User [cite: 67, 68, 69, 70]
def role_required(allowed_roles):
    def wrapper(fn):
        @wraps(fn)
        @jwt_required()
        def decorator(*args, **kwargs):
            claims = get_jwt()
            # Restricts access based on roles [cite: 13, 74, 79]
            if claims.get("role") not in allowed_roles:
                return jsonify({"msg": "Unauthorized access blocked"}), 403
            return fn(*args, **kwargs)
        return decorator
    return wrapper