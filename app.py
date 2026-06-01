import pyotp
from flask import Flask, request, jsonify
from flask_jwt_extended import JWTManager, create_access_token
from werkzeug.security import generate_password_hash, check_password_hash
from database import get_db
from auth_utils import role_required

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = "super-secret-key"
jwt = JWTManager(app)

# 1. User Registration [cite: 15, 94]
@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    # Fields required: Name, Email/Username, Password, Role [cite: 17, 18, 19, 20, 21]
    hashed_pw = generate_password_hash(data['password']) # [cite: 22, 23, 24, 95]
    secret = pyotp.random_base32() # [cite: 40, 96]
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (name, email, password, role, twofa_secret) VALUES (?, ?, ?, ?, ?)",
        (data['name'], data['email'], hashed_pw, data['role'], secret) # [cite: 57, 60, 61, 62, 63, 64]
    )
    conn.commit()
    conn.close()
    
    # Generate provisioning URI for QR code display [cite: 41, 97]
    totp = pyotp.totp.TOTP(secret)
    return jsonify({"qr_uri": totp.provisioning_uri(name=data['email'], issuer_name="SecureSystem")})

# 2. Login & 2FA Verification [cite: 26, 31, 107, 108]
@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    conn = get_db()
    user = conn.cursor().execute("SELECT * FROM users WHERE email=?", (data['email'],)).fetchone()
    conn.close()

    # Verify password and then 2FA [cite: 25, 43, 44, 100, 101]
    if user and check_password_hash(user.password, data['password']):
        totp = pyotp.totp.TOTP(user.twofa_secret)
        if totp.verify(data['twofa_code']):
            # Generate token after successful Login + 2FA [cite: 46, 48, 102]
            token = create_access_token(identity=user.email, additional_claims={"role": user.role})
            return jsonify(token=token) # [cite: 53, 121]
            
    return jsonify({"msg": "Login failed"}), 401

# 3. Protected Routes [cite: 10, 71, 92, 103, 104]
@app.route('/admin')
@role_required(['Admin']) # [cite: 76, 111, 124]
def admin(): return jsonify({"msg": "Admin Access Granted"})

@app.route('/manager')
@role_required(['Manager']) # [cite: 77, 112, 125]
def manager(): return jsonify({"msg": "Manager Access Granted"})

@app.route('/profile')
@role_required(['User', 'Manager', 'Admin']) # [cite: 78, 110, 113]
def profile(): return jsonify({"msg": "Profile Access Granted"})

if __name__ == '__main__':
    app.run(debug=True)