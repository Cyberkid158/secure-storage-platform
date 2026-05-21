import os
import hashlib

from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity

from encryption import encrypt_file, decrypt_file

file_routes = Blueprint('file_routes', __name__)

UPLOAD_FOLDER = 'encrypted_files'

# ======================================
# FILE UPLOAD
# ======================================
@file_routes.route('/upload', methods=['POST'])
@jwt_required()
def upload_file():

    if 'file' not in request.files:
        return jsonify({
            'message': 'No file uploaded'
        }), 400

    uploaded_file = request.files['file']

    password = request.form.get('password')

    if not password:
        return jsonify({
            'message': 'Encryption password required'
        }), 400

    file_data = uploaded_file.read()

    # Encrypt file
    encrypted_data, file_hash = encrypt_file(
        file_data,
        password
    )

    # Save encrypted file
    save_path = os.path.join(
        UPLOAD_FOLDER,
        uploaded_file.filename + '.enc'
    )

    with open(save_path, 'wb') as f:
        f.write(encrypted_data)

    return jsonify({
        'message': 'File encrypted and uploaded successfully',
        'sha256': file_hash
    }), 200

# ======================================
# FILE DECRYPTION
# ======================================
@file_routes.route('/decrypt/<filename>', methods=['POST'])
@jwt_required()
def decrypt_uploaded_file(filename):

    password = request.form.get('password')

    file_path = os.path.join(
        UPLOAD_FOLDER,
        filename
    )

    if not os.path.exists(file_path):
        return jsonify({
            'message': 'File not found'
        }), 404

    with open(file_path, 'rb') as f:
        encrypted_data = f.read()

    try:
        decrypted_data = decrypt_file(
            encrypted_data,
            password
        )

        # Verify integrity
        sha256_hash = hashlib.sha256(
            decrypted_data
        ).hexdigest()

        return jsonify({
            'message': 'File decrypted successfully',
            'sha256': sha256_hash
        }), 200

    except Exception as e:

        return jsonify({
            'message': 'Decryption failed',
            'error': str(e)
        }), 400
