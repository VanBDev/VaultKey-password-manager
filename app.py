import os
import re
import logging
import secrets
import hashlib
import base64
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urlparse

import jwt
from flask import Flask, request, jsonify, render_template, g
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
from dotenv import load_dotenv

load_dotenv()

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('app.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', secrets.token_hex(32))
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///passwords.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JWT_EXPIRATION_HOURS'] = 24

db = SQLAlchemy(app)
CORS(app, supports_credentials=True)


# ============ КРИПТОГРАФИЯ ============

class CryptoManager:
    """AES-256 шифрование с PBKDF2 для деривации ключа"""
    
    ITERATIONS = 100000
    KEY_LENGTH = 32  # 256 бит
    SALT_LENGTH = 16
    IV_LENGTH = 16
    
    @staticmethod
    def derive_key(password: str, salt: bytes) -> bytes:
        """Деривация ключа из пароля с использованием PBKDF2"""
        return hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt,
            CryptoManager.ITERATIONS,
            dklen=CryptoManager.KEY_LENGTH
        )
    
    @staticmethod
    def encrypt(plaintext: str, password: str) -> str:
        """Шифрование AES-256-CBC"""
        salt = secrets.token_bytes(CryptoManager.SALT_LENGTH)
        iv = secrets.token_bytes(CryptoManager.IV_LENGTH)
        key = CryptoManager.derive_key(password, salt)
        
        # Паддинг
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(plaintext.encode('utf-8')) + padder.finalize()
        
        # Шифрование
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        
        # Формат: salt + iv + ciphertext (base64)
        result = salt + iv + ciphertext
        return base64.b64encode(result).decode('utf-8')
    
    @staticmethod
    def decrypt(encrypted: str, password: str) -> str:
        """Дешифрование AES-256-CBC"""
        data = base64.b64decode(encrypted.encode('utf-8'))
        
        salt = data[:CryptoManager.SALT_LENGTH]
        iv = data[CryptoManager.SALT_LENGTH:CryptoManager.SALT_LENGTH + CryptoManager.IV_LENGTH]
        ciphertext = data[CryptoManager.SALT_LENGTH + CryptoManager.IV_LENGTH:]
        
        key = CryptoManager.derive_key(password, salt)
        
        # Дешифрование
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()
        
        # Удаление паддинга
        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded_data) + unpadder.finalize()
        
        return plaintext.decode('utf-8')
    
    @staticmethod
    def hash_password(password: str, salt: bytes = None) -> tuple:
        """Хеширование мастер-пароля с солью"""
        if salt is None:
            salt = secrets.token_bytes(32)
        
        password_hash = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt,
            CryptoManager.ITERATIONS
        )
        
        return base64.b64encode(password_hash).decode('utf-8'), base64.b64encode(salt).decode('utf-8')
    
    @staticmethod
    def verify_password(password: str, stored_hash: str, salt: str) -> bool:
        """Проверка мастер-пароля"""
        salt_bytes = base64.b64decode(salt.encode('utf-8'))
        computed_hash, _ = CryptoManager.hash_password(password, salt_bytes)
        return secrets.compare_digest(computed_hash, stored_hash)


# ============ МОДЕЛИ ============

class User(db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False, index=True)
    master_password_hash = db.Column(db.String(256), nullable=False)
    salt = db.Column(db.String(64), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime)
    
    passwords = db.relationship('PasswordEntry', backref='user', lazy=True, cascade='all, delete-orphan')
    logs = db.relationship('AuditLog', backref='user', lazy=True, cascade='all, delete-orphan')
    
    def set_password(self, password: str):
        self.master_password_hash, self.salt = CryptoManager.hash_password(password)
    
    def check_password(self, password: str) -> bool:
        return CryptoManager.verify_password(password, self.master_password_hash, self.salt)
    
    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'is_admin': self.is_admin,
            'created_at': self.created_at.isoformat(),
            'last_login': self.last_login.isoformat() if self.last_login else None
        }


class PasswordEntry(db.Model):
    __tablename__ = 'password_entries'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    website = db.Column(db.String(200), nullable=False)
    domain = db.Column(db.String(200), index=True)
    login = db.Column(db.String(200), nullable=False)
    encrypted_password = db.Column(db.Text, nullable=False)
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def to_dict(self, include_password=False, master_password=None):
        data = {
            'id': self.id,
            'website': self.website,
            'domain': self.domain,
            'login': self.login,
            'notes': self.notes,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat()
        }
        if include_password and master_password:
            try:
                data['password'] = CryptoManager.decrypt(self.encrypted_password, master_password)
            except Exception:
                data['password'] = None
        return data


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    action = db.Column(db.String(50), nullable=False)
    details = db.Column(db.Text)
    ip_address = db.Column(db.String(50))
    user_agent = db.Column(db.String(500))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    
    def to_dict(self):
        return {
            'id': self.id,
            'action': self.action,
            'details': self.details,
            'ip_address': self.ip_address,
            'created_at': self.created_at.isoformat()
        }


# ============ УТИЛИТЫ ============

def extract_domain(url: str) -> str:
    """Извлечение домена из URL"""
    if not url:
        return ''
    try:
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        parsed = urlparse(url)
        return parsed.netloc.lower()
    except Exception:
        return url.lower()


def log_action(user_id: int, action: str, details: str = None):
    """Логирование действий пользователя"""
    try:
        log = AuditLog(
            user_id=user_id,
            action=action,
            details=details,
            ip_address=request.remote_addr,
            user_agent=request.headers.get('User-Agent', '')[:500]
        )
        db.session.add(log)
        db.session.commit()
        logger.info(f"User {user_id}: {action} - {details}")
    except Exception as e:
        logger.error(f"Failed to log action: {e}")


def validate_password_strength(password: str) -> tuple:
    """Проверка надежности пароля"""
    if len(password) < 8:
        return False, "Пароль должен быть минимум 8 символов"
    if not re.search(r'[A-Z]', password):
        return False, "Пароль должен содержать заглавную букву"
    if not re.search(r'[a-z]', password):
        return False, "Пароль должен содержать строчную букву"
    if not re.search(r'\d', password):
        return False, "Пароль должен содержать цифру"
    return True, "OK"


def analyze_password(password: str) -> dict:
    """Анализ надёжности пароля с подробной оценкой"""
    score = 0
    issues = []
    suggestions = []
    
    # Длина пароля
    length = len(password)
    if length < 8:
        issues.append("Слишком короткий (менее 8 символов)")
        suggestions.append("Увеличьте длину до 12+ символов")
    elif length < 12:
        score += 1
        suggestions.append("Рекомендуется длина 12+ символов")
    elif length < 16:
        score += 2
    else:
        score += 3
    
    # Наличие строчных букв
    if re.search(r'[a-z]', password):
        score += 1
    else:
        issues.append("Нет строчных букв")
        suggestions.append("Добавьте строчные буквы (a-z)")
    
    # Наличие заглавных букв
    if re.search(r'[A-Z]', password):
        score += 1
    else:
        issues.append("Нет заглавных букв")
        suggestions.append("Добавьте заглавные буквы (A-Z)")
    
    # Наличие цифр
    if re.search(r'\d', password):
        score += 1
    else:
        issues.append("Нет цифр")
        suggestions.append("Добавьте цифры (0-9)")
    
    # Наличие спецсимволов
    if re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?/\\|`~]', password):
        score += 2
    else:
        issues.append("Нет специальных символов")
        suggestions.append("Добавьте спецсимволы (!@#$%^&*)")
    
    # Проверка на распространённые паттерны
    common_patterns = ['123456', 'password', 'qwerty', 'abc123', '111111', 'admin', 'letmein', 'welcome']
    if any(pattern in password.lower() for pattern in common_patterns):
        score = max(0, score - 3)
        issues.append("Содержит распространённый паттерн")
        suggestions.append("Избегайте простых комбинаций")
    
    # Проверка на повторяющиеся символы
    if re.search(r'(.)\1{2,}', password):
        score = max(0, score - 1)
        issues.append("Содержит повторяющиеся символы")
    
    # Определение уровня надёжности
    if score <= 2:
        strength = 'weak'
        strength_text = 'Слабый'
    elif score <= 4:
        strength = 'medium'
        strength_text = 'Средний'
    elif score <= 6:
        strength = 'good'
        strength_text = 'Хороший'
    else:
        strength = 'strong'
        strength_text = 'Надёжный'
    
    return {
        'score': score,
        'max_score': 9,
        'strength': strength,
        'strength_text': strength_text,
        'issues': issues,
        'suggestions': suggestions
    }


def generate_strong_password(length: int = 16) -> str:
    """Генерация надёжного пароля"""
    import string
    
    # Гарантируем наличие всех типов символов
    lowercase = string.ascii_lowercase
    uppercase = string.ascii_uppercase
    digits = string.digits
    special = '!@#$%^&*'
    
    # Минимум по одному символу каждого типа
    password = [
        secrets.choice(lowercase),
        secrets.choice(uppercase),
        secrets.choice(digits),
        secrets.choice(special)
    ]
    
    # Остальные символы случайные
    all_chars = lowercase + uppercase + digits + special
    password += [secrets.choice(all_chars) for _ in range(length - 4)]
    
    # Перемешиваем
    import random
    random.shuffle(password)
    
    return ''.join(password)


def sanitize_input(text: str) -> str:
    """Очистка входных данных от XSS"""
    if not text:
        return text
    # Экранирование HTML
    text = text.replace('&', '&amp;')
    text = text.replace('<', '&lt;')
    text = text.replace('>', '&gt;')
    text = text.replace('"', '&quot;')
    text = text.replace("'", '&#x27;')
    return text


# ============ JWT АВТОРИЗАЦИЯ ============

def create_token(user_id: int, username: str) -> str:
    """Создание JWT токена"""
    payload = {
        'user_id': user_id,
        'username': username,
        'exp': datetime.utcnow() + timedelta(hours=app.config['JWT_EXPIRATION_HOURS']),
        'iat': datetime.utcnow()
    }
    return jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')


def token_required(f):
    """Декоратор проверки JWT токена"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        
        # Токен из заголовка Authorization
        auth_header = request.headers.get('Authorization')
        if auth_header and auth_header.startswith('Bearer '):
            token = auth_header.split(' ')[1]
        
        # Или из cookie
        if not token:
            token = request.cookies.get('token')
        
        if not token:
            return jsonify({'error': 'Токен не предоставлен'}), 401
        
        try:
            payload = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            g.user_id = payload['user_id']
            g.username = payload['username']
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Токен истек'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Недействительный токен'}), 401
        
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    """Декоратор проверки прав администратора"""
    @wraps(f)
    @token_required
    def decorated(*args, **kwargs):
        user = User.query.get(g.user_id)
        if not user or not user.is_admin:
            return jsonify({'error': 'Требуются права администратора'}), 403
        return f(*args, **kwargs)
    return decorated


# ============ РОУТЫ СТРАНИЦ ============

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/login')
def login_page():
    return render_template('login.html')


# ============ API АУТЕНТИФИКАЦИИ ============

@app.route('/api/register', methods=['POST'])
def register():
    """Регистрация нового пользователя"""
    data = request.json
    
    username = data.get('username', '').strip()
    password = data.get('password', '')
    
    # Валидация
    if not username or len(username) < 3:
        return jsonify({'error': 'Имя пользователя минимум 3 символа'}), 400
    
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return jsonify({'error': 'Имя пользователя может содержать только буквы, цифры и _'}), 400
    
    valid, msg = validate_password_strength(password)
    if not valid:
        return jsonify({'error': msg}), 400
    
    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Пользователь уже существует'}), 400
    
    # Первый пользователь - админ
    is_first = User.query.count() == 0
    
    user = User(username=username, is_admin=is_first)
    user.set_password(password)
    
    db.session.add(user)
    db.session.commit()
    
    log_action(user.id, 'register', f'Новый пользователь: {username}')
    logger.info(f"New user registered: {username}")
    
    return jsonify({'message': 'Регистрация успешна'}), 201


@app.route('/api/login', methods=['POST'])
def login():
    """Вход пользователя"""
    data = request.json
    
    username = data.get('username', '').strip()
    password = data.get('password', '')
    
    user = User.query.filter_by(username=username).first()
    
    if not user or not user.check_password(password):
        logger.warning(f"Failed login attempt for: {username}")
        return jsonify({'error': 'Неверные учетные данные'}), 401
    
    user.last_login = datetime.utcnow()
    db.session.commit()
    
    token = create_token(user.id, user.username)
    log_action(user.id, 'login', 'Успешный вход')
    
    response = jsonify({
        'message': 'Вход выполнен',
        'token': token,
        'user': user.to_dict()
    })
    response.set_cookie('token', token, httponly=True, samesite='Strict', max_age=86400)
    
    return response


@app.route('/api/logout', methods=['POST'])
@token_required
def logout():
    """Выход пользователя"""
    log_action(g.user_id, 'logout', 'Выход из системы')
    
    response = jsonify({'message': 'Выход выполнен'})
    response.delete_cookie('token')
    
    return response


@app.route('/api/me', methods=['GET'])
@token_required
def get_current_user():
    """Получение текущего пользователя"""
    user = User.query.get(g.user_id)
    if not user:
        return jsonify({'error': 'Пользователь не найден'}), 404
    return jsonify(user.to_dict())


# ============ API ПАРОЛЕЙ ============

@app.route('/api/passwords', methods=['GET'])
@token_required
def get_passwords():
    """Получение списка паролей"""
    search = request.args.get('q', '')
    
    query = PasswordEntry.query.filter_by(user_id=g.user_id)
    
    if search:
        query = query.filter(
            db.or_(
                PasswordEntry.website.ilike(f'%{search}%'),
                PasswordEntry.login.ilike(f'%{search}%'),
                PasswordEntry.domain.ilike(f'%{search}%')
            )
        )
    
    passwords = query.order_by(PasswordEntry.website).all()
    return jsonify([p.to_dict() for p in passwords])


@app.route('/api/passwords/<int:id>', methods=['GET'])
@token_required
def get_password(id):
    """Получение пароля с расшифровкой"""
    entry = PasswordEntry.query.filter_by(id=id, user_id=g.user_id).first_or_404()
    
    # Мастер-пароль из заголовка для расшифровки
    master_password = request.headers.get('X-Master-Password')
    if not master_password:
        return jsonify({'error': 'Требуется мастер-пароль'}), 400
    
    # Проверяем мастер-пароль
    user = User.query.get(g.user_id)
    if not user.check_password(master_password):
        return jsonify({'error': 'Неверный мастер-пароль'}), 401
    
    log_action(g.user_id, 'view_password', f'Просмотр: {entry.website}')
    
    return jsonify(entry.to_dict(include_password=True, master_password=master_password))


@app.route('/api/passwords', methods=['POST'])
@token_required
def create_password():
    """Создание новой записи пароля"""
    data = request.json
    
    website = sanitize_input(data.get('website', '').strip())
    login = sanitize_input(data.get('login', '').strip())
    password = data.get('password', '')
    notes = sanitize_input(data.get('notes', ''))
    master_password = request.headers.get('X-Master-Password')
    
    if not website or not login or not password:
        return jsonify({'error': 'Заполните обязательные поля'}), 400
    
    if not master_password:
        return jsonify({'error': 'Требуется мастер-пароль'}), 400
    
    # Проверяем мастер-пароль
    user = User.query.get(g.user_id)
    if not user.check_password(master_password):
        return jsonify({'error': 'Неверный мастер-пароль'}), 401
    
    # Шифруем пароль
    encrypted = CryptoManager.encrypt(password, master_password)
    
    entry = PasswordEntry(
        user_id=g.user_id,
        website=website,
        domain=extract_domain(website),
        login=login,
        encrypted_password=encrypted,
        notes=notes
    )
    
    db.session.add(entry)
    db.session.commit()
    
    log_action(g.user_id, 'create_password', f'Создан: {website}')
    
    return jsonify(entry.to_dict()), 201


@app.route('/api/passwords/<int:id>', methods=['PUT'])
@token_required
def update_password(id):
    """Обновление записи пароля"""
    entry = PasswordEntry.query.filter_by(id=id, user_id=g.user_id).first_or_404()
    data = request.json
    master_password = request.headers.get('X-Master-Password')
    
    if not master_password:
        return jsonify({'error': 'Требуется мастер-пароль'}), 400
    
    user = User.query.get(g.user_id)
    if not user.check_password(master_password):
        return jsonify({'error': 'Неверный мастер-пароль'}), 401
    
    if 'website' in data:
        entry.website = sanitize_input(data['website'].strip())
        entry.domain = extract_domain(entry.website)
    if 'login' in data:
        entry.login = sanitize_input(data['login'].strip())
    if 'password' in data and data['password']:
        entry.encrypted_password = CryptoManager.encrypt(data['password'], master_password)
    if 'notes' in data:
        entry.notes = sanitize_input(data['notes'])
    
    entry.updated_at = datetime.utcnow()
    db.session.commit()
    
    log_action(g.user_id, 'update_password', f'Обновлен: {entry.website}')
    
    return jsonify(entry.to_dict())


@app.route('/api/passwords/<int:id>', methods=['DELETE'])
@token_required
def delete_password(id):
    """Удаление записи пароля"""
    entry = PasswordEntry.query.filter_by(id=id, user_id=g.user_id).first_or_404()
    
    website = entry.website
    db.session.delete(entry)
    db.session.commit()
    
    log_action(g.user_id, 'delete_password', f'Удален: {website}')
    
    return '', 204


# ============ API АВТОЗАПОЛНЕНИЯ ============

@app.route('/api/autofill', methods=['GET'])
@token_required
def autofill():
    """Поиск пароля для автозаполнения"""
    url = request.args.get('url', '')
    domain = extract_domain(url)
    
    if not domain:
        return jsonify({'found': False})
    
    master_password = request.headers.get('X-Master-Password')
    if not master_password:
        return jsonify({'error': 'Требуется мастер-пароль'}), 400
    
    user = User.query.get(g.user_id)
    if not user.check_password(master_password):
        return jsonify({'error': 'Неверный мастер-пароль'}), 401
    
    # Ищем по домену
    entry = PasswordEntry.query.filter(
        PasswordEntry.user_id == g.user_id,
        PasswordEntry.domain.ilike(f'%{domain}%')
    ).first()
    
    if entry:
        log_action(g.user_id, 'autofill', f'Автозаполнение: {domain}')
        return jsonify({
            'found': True,
            'login': entry.login,
            'password': CryptoManager.decrypt(entry.encrypted_password, master_password)
        })
    
    return jsonify({'found': False})


# ============ API АНАЛИЗА ПАРОЛЕЙ ============

@app.route('/api/passwords/analyze', methods=['GET'])
@token_required
def analyze_passwords():
    """Анализ всех паролей пользователя"""
    master_password = request.headers.get('X-Master-Password')
    if not master_password:
        return jsonify({'error': 'Требуется мастер-пароль'}), 400
    
    user = User.query.get(g.user_id)
    if not user.check_password(master_password):
        return jsonify({'error': 'Неверный мастер-пароль'}), 401
    
    entries = PasswordEntry.query.filter_by(user_id=g.user_id).all()
    
    total = len(entries)
    weak = []
    medium = []
    good = []
    strong = []
    
    for entry in entries:
        try:
            decrypted = CryptoManager.decrypt(entry.encrypted_password, master_password)
            analysis = analyze_password(decrypted)
            
            entry_data = {
                'id': entry.id,
                'website': entry.website,
                'login': entry.login,
                'analysis': analysis
            }
            
            if analysis['strength'] == 'weak':
                weak.append(entry_data)
            elif analysis['strength'] == 'medium':
                medium.append(entry_data)
            elif analysis['strength'] == 'good':
                good.append(entry_data)
            else:
                strong.append(entry_data)
        except Exception:
            weak.append({
                'id': entry.id,
                'website': entry.website,
                'login': entry.login,
                'analysis': {'strength': 'unknown', 'strength_text': 'Ошибка анализа'}
            })
    
    # Общая статистика
    stats = {
        'total': total,
        'weak_count': len(weak),
        'medium_count': len(medium),
        'good_count': len(good),
        'strong_count': len(strong),
        'weak_percentage': round(len(weak) / total * 100, 1) if total > 0 else 0,
        'security_score': round((len(good) * 2 + len(strong) * 3) / (total * 3) * 100, 1) if total > 0 else 0
    }
    
    log_action(g.user_id, 'analyze_passwords', f'Проанализировано: {total} паролей')
    
    return jsonify({
        'stats': stats,
        'weak': weak,
        'medium': medium,
        'good': good,
        'strong': strong
    })


@app.route('/api/passwords/generate', methods=['GET'])
@token_required
def generate_password_api():
    """Генерация надёжного пароля"""
    length = request.args.get('length', 16, type=int)
    length = max(8, min(32, length))  # Ограничение 8-32 символа
    
    password = generate_strong_password(length)
    analysis = analyze_password(password)
    
    return jsonify({
        'password': password,
        'analysis': analysis
    })


# ============ API ЛОГОВ ============

@app.route('/api/logs', methods=['GET'])
@token_required
def get_logs():
    """Получение логов пользователя"""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 50, type=int)
    
    logs = AuditLog.query.filter_by(user_id=g.user_id)\
        .order_by(AuditLog.created_at.desc())\
        .paginate(page=page, per_page=per_page, error_out=False)
    
    return jsonify({
        'logs': [log.to_dict() for log in logs.items],
        'total': logs.total,
        'pages': logs.pages,
        'page': page
    })


# ============ ADMIN API ============

@app.route('/admin')
@token_required
def admin_page():
    user = User.query.get(g.user_id)
    if not user or not user.is_admin:
        return render_template('index.html')
    return render_template('admin.html')


@app.route('/api/admin/stats', methods=['GET'])
@admin_required
def admin_stats():
    """Статистика системы"""
    from sqlalchemy import func
    
    total_users = User.query.count()
    total_passwords = PasswordEntry.query.count()
    total_logs = AuditLog.query.count()
    
    # За последние 7 дней
    week_ago = datetime.utcnow() - timedelta(days=7)
    new_users_week = User.query.filter(User.created_at >= week_ago).count()
    new_passwords_week = PasswordEntry.query.filter(PasswordEntry.created_at >= week_ago).count()
    logs_week = AuditLog.query.filter(AuditLog.created_at >= week_ago).count()
    
    # Активность по дням
    daily_activity = db.session.query(
        func.date(AuditLog.created_at).label('date'),
        func.count(AuditLog.id).label('count')
    ).filter(AuditLog.created_at >= week_ago)\
     .group_by(func.date(AuditLog.created_at))\
     .order_by(func.date(AuditLog.created_at)).all()
    
    # Топ действий
    top_actions = db.session.query(
        AuditLog.action,
        func.count(AuditLog.id).label('count')
    ).group_by(AuditLog.action)\
     .order_by(func.count(AuditLog.id).desc()).limit(10).all()
    
    # Топ доменов
    top_domains = db.session.query(
        PasswordEntry.domain,
        func.count(PasswordEntry.id).label('count')
    ).filter(PasswordEntry.domain != None, PasswordEntry.domain != '')\
     .group_by(PasswordEntry.domain)\
     .order_by(func.count(PasswordEntry.id).desc()).limit(10).all()
    
    return jsonify({
        'total_users': total_users,
        'total_passwords': total_passwords,
        'total_logs': total_logs,
        'new_users_week': new_users_week,
        'new_passwords_week': new_passwords_week,
        'logs_week': logs_week,
        'daily_activity': [{'date': str(d[0]), 'count': d[1]} for d in daily_activity],
        'top_actions': [{'action': a[0], 'count': a[1]} for a in top_actions],
        'top_domains': [{'domain': d[0] or 'Unknown', 'count': d[1]} for d in top_domains]
    })


@app.route('/api/admin/users', methods=['GET'])
@admin_required
def admin_get_users():
    """Список пользователей"""
    page = request.args.get('page', 1, type=int)
    search = request.args.get('q', '')
    
    query = User.query
    if search:
        query = query.filter(User.username.ilike(f'%{search}%'))
    
    users = query.order_by(User.created_at.desc()).paginate(page=page, per_page=20, error_out=False)
    
    result = []
    for u in users.items:
        data = u.to_dict()
        data['passwords_count'] = PasswordEntry.query.filter_by(user_id=u.id).count()
        data['logs_count'] = AuditLog.query.filter_by(user_id=u.id).count()
        result.append(data)
    
    return jsonify({
        'users': result,
        'total': users.total,
        'pages': users.pages,
        'page': page
    })


@app.route('/api/admin/users/<int:id>', methods=['GET'])
@admin_required
def admin_get_user(id):
    """Детали пользователя"""
    user = User.query.get_or_404(id)
    data = user.to_dict()
    
    data['passwords_count'] = PasswordEntry.query.filter_by(user_id=id).count()
    data['recent_logs'] = [log.to_dict() for log in 
        AuditLog.query.filter_by(user_id=id).order_by(AuditLog.created_at.desc()).limit(20).all()]
    
    # Домены пользователя
    from sqlalchemy import func
    domains = db.session.query(
        PasswordEntry.domain,
        func.count(PasswordEntry.id).label('count')
    ).filter(PasswordEntry.user_id == id)\
     .group_by(PasswordEntry.domain).all()
    data['domains'] = [{'domain': d[0] or 'Unknown', 'count': d[1]} for d in domains]
    
    return jsonify(data)


@app.route('/api/admin/users/<int:id>', methods=['PUT'])
@admin_required
def admin_update_user(id):
    """Обновление пользователя"""
    user = User.query.get_or_404(id)
    data = request.json
    
    # Нельзя изменить себя
    if user.id == g.user_id and 'is_admin' in data:
        return jsonify({'error': 'Нельзя изменить свои права'}), 400
    
    if 'is_admin' in data:
        user.is_admin = data['is_admin']
    
    db.session.commit()
    log_action(g.user_id, 'admin_update_user', f'Обновлен: {user.username}')
    
    return jsonify(user.to_dict())


@app.route('/api/admin/users/<int:id>', methods=['DELETE'])
@admin_required
def admin_delete_user(id):
    """Удаление пользователя"""
    user = User.query.get_or_404(id)
    
    if user.id == g.user_id:
        return jsonify({'error': 'Нельзя удалить себя'}), 400
    
    username = user.username
    db.session.delete(user)
    db.session.commit()
    
    log_action(g.user_id, 'admin_delete_user', f'Удален: {username}')
    return '', 204


@app.route('/api/admin/logs', methods=['GET'])
@admin_required
def admin_get_logs():
    """Все логи системы"""
    page = request.args.get('page', 1, type=int)
    user_id = request.args.get('user_id', type=int)
    action = request.args.get('action', '')
    
    query = AuditLog.query
    if user_id:
        query = query.filter_by(user_id=user_id)
    if action:
        query = query.filter_by(action=action)
    
    logs = query.order_by(AuditLog.created_at.desc()).paginate(page=page, per_page=50, error_out=False)
    
    result = []
    for log in logs.items:
        data = log.to_dict()
        data['username'] = User.query.get(log.user_id).username if User.query.get(log.user_id) else 'Deleted'
        result.append(data)
    
    return jsonify({
        'logs': result,
        'total': logs.total,
        'pages': logs.pages,
        'page': page
    })


# ============ ЗАПУСК ============

if __name__ == '__main__':
    import webbrowser
    import threading
    import os
    
    with app.app_context():
        db.create_all()
        logger.info("Database initialized")
    
    # Открываем браузер только в основном процессе (не в reloader)
    if os.environ.get('WERKZEUG_RUN_MAIN') != 'true':
        def open_browser():
            webbrowser.open('http://localhost:5000')
        
        threading.Timer(1.5, open_browser).start()
    
    app.run(debug=True, host='0.0.0.0', port=5000)
