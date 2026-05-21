from flask import Blueprint
from flask import request
from flask import jsonify

from models import db
from models import User

from werkzeug.security import generate_password_hash
from werkzeug.security import check_password_hash

from flask_jwt_extended import create_access_token

auth = Blueprint('auth', __name__)

# ==========================================
# REGISTER
# ==========================================
@auth.route('/register', methods=['POST'])
def register():

    data = request.get_json()

    username = data.get('username')

    email = data.get('email')

    password = data.get('password')

    role = data.get('role', 'user')

    # ======================================
    # CHECK EXISTING USER
    # ======================================
    existing_user = User.query.filter(
        (User.username == username) |
        (User.email == email)
    ).first()

    if existing_user:

        return jsonify({
            'message': 'User already exists'
        }), 400

    # ======================================
    # HASH PASSWORD
    # ======================================
    hashed_password = generate_password_hash(
        password
    )

    # ======================================
    # CREATE USER
    # ======================================
    new_user = User(
        username=username,
        email=email,
        password=hashed_password,
        role=role
    )

    db.session.add(new_user)

    db.session.commit()

    return jsonify({
        'message': 'User registered successfully'
    }), 201

# ==========================================
# LOGIN
# ==========================================
@auth.route('/login', methods=['POST'])
def login():

    data = request.get_json()

    username = data.get('username')

    password = data.get('password')

    user = User.query.filter_by(
        username=username
    ).first()

    if not user:

        return jsonify({
            'message': 'Invalid username or password'
        }), 401

    if not check_password_hash(
        user.password,
        password
    ):

        return jsonify({
            'message': 'Invalid username or password'
        }), 401

    # ======================================
    # JWT TOKEN
    # ======================================
    access_token = create_access_token(
        identity={
            'username': user.username,
            'role': user.role
        }
    )

    return jsonify({
        'message': 'Login successful',
        'token': access_token,
        'role': user.role
    }), 200
