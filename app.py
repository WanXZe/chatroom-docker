"""
Flask 聊天室后端 — 用户认证 + JWT 签发
WebSocket 广播由 Go (:5001) 处理
Python 代码执行由 Go 端直接处理（通过 WebSocket）
本文件提供 /run_python HTTP 端点作为备选
"""
from flask import Flask, render_template, jsonify, request, redirect, url_for
from functools import wraps
import json
import jwt
import subprocess
import tempfile
from datetime import datetime, timedelta
from uuid import uuid4
import os

app = Flask(__name__)
PATH = os.path.abspath(os.path.dirname(__file__))


def load_secret_key(folder_path):
    """读取 JWT 密钥，不存在则生成"""
    file = os.path.join(folder_path, 'secretKey.txt')
    if os.path.exists(file):
        with open(file, 'r', encoding='utf-8') as f:
            content = f.read().strip()
            if content:
                return content
    secret = str(uuid4())
    with open(file, 'w', encoding='utf-8') as f:
        f.write(secret)
    return secret



secretKey = load_secret_key(PATH)
print(f"[Flask] JWT secret (first 8): {secretKey[:8]}...")


# ==================== User DB ====================
def get_users():
    f = os.path.join(PATH, 'userDict.json')
    if not os.path.exists(f):
        return {}
    with open(f, 'r', encoding='utf-8') as fb:
        return json.load(fb)


def save_users(users):
    f = os.path.join(PATH, 'userDict.json')
    with open(f, 'w', encoding='utf-8') as fb:
        json.dump(users, fb, ensure_ascii=False, indent=2)


def init_users():
    f = os.path.join(PATH, 'userDict.json')
    if not os.path.exists(f):
        save_users({"test": "123456"})


# ==================== JWT ====================
def generate_token(userID):
    payload = {
        "userID": userID,
        "exp": datetime.utcnow() + timedelta(hours=24)
    }
    token = jwt.encode(payload, secretKey, algorithm='HS256')
    if isinstance(token, bytes):
        token = token.decode('utf-8')
    return token


def verify_token(token):
    if not token:
        return None
    try:
        return jwt.decode(token, secretKey, algorithms=['HS256'])
    except Exception:
        return None


# ==================== Auth Decorator ====================
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get('token')
        payload = verify_token(token)
        if not payload:
            return jsonify({'code': 401, 'msg': '请先登录'}), 401
        request.current_user = payload
        return f(*args, **kwargs)
    return decorated


# ==================== Pages ====================
@app.route('/')
def index():
    token = request.cookies.get('token')
    if verify_token(token):
        return redirect(url_for('chat'))
    return render_template('index.html')


@app.route('/chat')
def chat():
    token = request.cookies.get('token')
    payload = verify_token(token)
    if not payload:
        return redirect(url_for('index'))
    return render_template('chat.html', username=payload['userID'])


# ==================== API ====================
@app.route('/api/login', methods=['POST'])
def login():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')

    if not username or not password:
        return jsonify({'code': 1, 'msg': '用户名和密码不能为空'}), 400

    users = get_users()
    if users.get(username) == password:
        token = generate_token(username)
        resp = jsonify({'code': 0, 'msg': '登录成功', 'token': token})
        resp.set_cookie('token', token, httponly=False, secure=False,
                        samesite='Lax', max_age=86400, path='/')
        return resp
    return jsonify({'code': 1, 'msg': '用户名或密码错误'}), 401


@app.route('/api/register', methods=['POST'])
def register():
    username = request.form.get('register_username', '').strip()
    password = request.form.get('register_password', '')
    confirm = request.form.get('register_confirm_password', '')

    if not username or not password:
        return jsonify({'code': 1, 'msg': '用户名和密码不能为空'}), 400
    if password != confirm:
        return jsonify({'code': 1, 'msg': '两次密码不一致'}), 400

    users = get_users()
    if username in users:
        return jsonify({'code': 1, 'msg': '用户名已存在'}), 400

    users[username] = password
    save_users(users)

    token = generate_token(username)
    resp = jsonify({'code': 0, 'msg': '注册成功', 'token': token})
    resp.set_cookie('token', token, httponly=False, secure=False,
                    samesite='Lax', max_age=86400, path='/')
    return resp


@app.route('/api/me')
@login_required
def me():
    return jsonify({'code': 0, 'user': request.current_user['userID']})


@app.route('/api/health')
def health():
    return jsonify({'status': 'ok'})


@app.route('/run_python', methods=['POST'])
@login_required
def run_python():
    """HTTP 备选：执行 Python 代码（主要走 Go WebSocket）"""
    data = request.get_json(silent=True) or {}
    code = data.get('code', '')
    if not code:
        return jsonify({'error': '代码不能为空'}), 400

    try:
        with tempfile.NamedTemporaryFile(
            mode='w', suffix='.py', delete=False, encoding='utf-8'
        ) as f:
            f.write(code)
            tmpname = f.name

        result = subprocess.run(
            ['python3', tmpname],
            capture_output=True, text=True, timeout=5
        )
        output = (result.stdout + result.stderr).strip() or '(无输出)'
        os.unlink(tmpname)
        return jsonify({'output': output})

    except subprocess.TimeoutExpired:
        return jsonify({'error': '执行超时 (5秒限制)'}), 408
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ==================== Start ====================
if __name__ == "__main__":
    init_users()
    print(f"\n{'='*50}")
    print(f"  Flask chat server → http://localhost:5000")
    print(f"  Go WebSocket     → ws://localhost:5001/api/websocket")
    print(f"  Test account: test / 123456")
    print(f"{'='*50}\n")
    app.run(host='0.0.0.0', port=5000, debug=True)
