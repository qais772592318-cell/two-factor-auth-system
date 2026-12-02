
import os
import hashlib
import secrets
import psycopg
from psycopg.rows import dict_row


# ==========================================
# إعداد اتصال قاعدة بيانات Neon
# ==========================================

DATABASE_URL = os.environ.get("DATABASE_URL", "")


def connect_db():
    if not DATABASE_URL:
        raise RuntimeError(
            "لم يتم ضبط متغير DATABASE_URL"
        )

    return psycopg.connect(
        DATABASE_URL,
        row_factory=dict_row,
        connect_timeout=15
    )


# ==========================================
# إنشاء جداول قاعدة البيانات
# ==========================================

def create_database():

    with connect_db() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id BIGSERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                email TEXT,
                password_hash TEXT NOT NULL,
                otp_secret TEXT NOT NULL,
                two_factor_enabled BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS email TEXT
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS email_otps (
                user_id BIGINT PRIMARY KEY
                    REFERENCES users(id) ON DELETE CASCADE,
                otp_hash TEXT NOT NULL,
                expires_at BIGINT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS otp_attempts (
                user_id BIGINT PRIMARY KEY
                    REFERENCES users(id) ON DELETE CASCADE,
                attempts INTEGER NOT NULL DEFAULT 0,
                locked_until BIGINT NOT NULL DEFAULT 0
            )
        """)

    print("تم تجهيز قاعدة بيانات Neon بنجاح")


# ==========================================
# تجزئة كلمات المرور
# ==========================================

def hash_password(password):

    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        600000
    )

    return salt.hex() + ":" + password_hash.hex()


# ==========================================
# التحقق من كلمة المرور
# ==========================================

def verify_password(password, stored_hash):

    try:
        salt_hex, original_hash = stored_hash.split(":")

        salt = bytes.fromhex(salt_hex)

        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            600000
        )

        return secrets.compare_digest(
            new_hash.hex(),
            original_hash
        )

    except (ValueError, TypeError, AttributeError):
        return False


# ==========================================
# تشغيل اختبار قاعدة البيانات
# ==========================================

if __name__ == "__main__":

    create_database()

    print("اختبار تجزئة كلمة المرور")

    password = "Test123456"

    hashed = hash_password(password)

    print("تمت تجزئة كلمة المرور")

    print(
        "التحقق من كلمة المرور:",
        verify_password(password, hashed)
    )

    print("انتهى الاختبار")
