
from flask import (
    Flask, request, redirect, url_for,
    session, render_template_string
)
import secrets
import time
import hashlib
import os
import html
import requests

from database import (
    connect_db,
    create_database,
    hash_password,
    verify_password
)


# ==========================================
# إعدادات Brevo
# ==========================================

BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "")
SENDER_EMAIL = os.environ.get("SENDER_EMAIL", "")


# ==========================================
# إعداد التطبيق
# ==========================================

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY", "")

if not app.secret_key:
    if os.environ.get("RENDER"):
        raise RuntimeError(
            "يجب ضبط SECRET_KEY في إعدادات Render"
        )

    SECRET_FILE = "flask_secret.key"

    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "r") as file:
            app.secret_key = file.read().strip()
    else:
        app.secret_key = secrets.token_hex(32)

        with open(SECRET_FILE, "w") as file:
            file.write(app.secret_key)


app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("COOKIE_SECURE", "1" if os.environ.get("RENDER") else "0") == "1"
)
app.config["PERMANENT_SESSION_LIFETIME"] = 1800


# ==========================================
# تجهيز قاعدة البيانات
# ==========================================

create_database()


# ==========================================
# إخفاء البريد الإلكتروني
# ==========================================

def mask_email(email):

    name, domain = email.split("@", 1)

    if len(name) <= 2:
        hidden = name[0] + "***"
    else:
        hidden = name[:2] + "***"

    return hidden + "@" + domain


# ==========================================
# إرسال رمز OTP عبر Brevo API
# ==========================================

def send_otp(email, otp):

    if not BREVO_API_KEY:
        raise ValueError(
            "لم يتم ضبط مفتاح BREVO_API_KEY"
        )

    if not SENDER_EMAIL:
        raise ValueError(
            "لم يتم ضبط البريد SENDER_EMAIL"
        )

    url = "https://api.brevo.com/v3/smtp/email"

    headers = {
        "accept": "application/json",
        "api-key": BREVO_API_KEY,
        "content-type": "application/json"
    }

    payload = {
        "sender": {
            "name": "TwoFactorAuth",
            "email": SENDER_EMAIL
        },
        "to": [
            {
                "email": email
            }
        ],
        "subject": "رمز التحقق - نظام المصادقة الثنائية",
        "textContent": f"""
مرحباً بك،

رمز التحقق الخاص بك هو:

{otp}

صلاحية الرمز 5 دقائق فقط.

إذا لم تطلب تسجيل الدخول، فتجاهل هذه الرسالة.

نظام المصادقة الثنائية
"""
    }

    response = requests.post(
        url,
        headers=headers,
        json=payload,
        timeout=20
    )

    if response.status_code not in (200, 201, 202):
        raise RuntimeError(
            f"فشل إرسال البريد عبر Brevo: "
            f"{response.status_code} - {response.text[:500]}"
        )

    return True


# ==========================================
# حفظ رمز OTP بصورة مجزأة
# ==========================================

def save_otp(user_id, otp):

    expires_at = int(time.time()) + 300

    otp_hash = hashlib.sha256(
        f"{user_id}:{otp}:{expires_at}".encode()
    ).hexdigest()

    with connect_db() as conn:

        conn.execute("""
            INSERT INTO email_otps
            (user_id, otp_hash, expires_at)
            VALUES (%s, %s, %s)
            ON CONFLICT (user_id)
            DO UPDATE SET
                otp_hash = EXCLUDED.otp_hash,
                expires_at = EXCLUDED.expires_at
        """, (
            user_id,
            otp_hash,
            expires_at
        ))


# ==========================================
# تصميم الواجهة
# ==========================================

PAGE = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">

<head>
<meta charset="UTF-8">

<meta name="viewport"
content="width=device-width, initial-scale=1">

<title>نظام المصادقة الثنائية</title>

<style>

body {
    font-family: Arial, sans-serif;
    background: #eef2f7;
    text-align: center;
    padding: 25px 12px;
}

.container {
    background: white;
    max-width: 400px;
    margin: auto;
    padding: 22px;
    border-radius: 12px;
    box-shadow: 0 3px 12px #ccc;
}

input, button {
    width: 90%;
    padding: 12px;
    margin: 9px;
    border-radius: 7px;
    border: 1px solid #ccc;
    box-sizing: border-box;
}

button {
    background: #145da0;
    color: white;
    border: none;
    font-size: 16px;
    cursor: pointer;
}

button:hover {
    background: #0d477c;
}

.message {
    color: #145da0;
    margin: 15px;
}

a {
    color: #145da0;
}

.email {
    background: #eef5ff;
    padding: 10px;
    border-radius: 7px;
    direction: ltr;
    display: inline-block;
}

.timer {
    color: #145da0;
    font-weight: bold;
    margin: 12px;
}

</style>
</head>

<body>

<div class="container">

<h2>نظام المصادقة الثنائية الآمن</h2>

<h3>{{ title }}</h3>

{{ content|safe }}

<div class="message">{{ message }}</div>

</div>

</body>
</html>
"""


# ==========================================
# إنشاء حساب جديد
# ==========================================

@app.route("/", methods=["GET", "POST"])
def register():

    message = ""

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        confirm = request.form.get(
            "confirm", ""
        )

        if len(username) < 3:

            message = "اسم المستخدم يجب أن يكون 3 أحرف على الأقل"

        elif (
            "@" not in email
            or "." not in email.split("@")[-1]
        ):

            message = "أدخل بريداً إلكترونياً صحيحاً"

        elif len(password) < 10:

            message = "كلمة المرور يجب أن تكون 10 أحرف على الأقل"

        elif password != confirm:

            message = "كلمتا المرور غير متطابقتين"

        else:

            try:

                with connect_db() as conn:

                    conn.execute("""
                        INSERT INTO users
                        (
                            username,
                            email,
                            password_hash,
                            otp_secret,
                            two_factor_enabled
                        )
                        VALUES (%s, %s, %s, %s, %s)
                    """, (
                        username,
                        email,
                        hash_password(password),
                        secrets.token_hex(20),
                        True
                    ))

                message = "تم إنشاء الحساب بنجاح"

            except Exception as error:

                print("خطأ إنشاء الحساب:", error)

                message = (
                    "تعذر إنشاء الحساب. "
                    "قد يكون اسم المستخدم مستخدماً مسبقاً."
                )

    content = """
    <form method="POST">

    <input
    name="username"
    placeholder="اسم المستخدم"
    required>

    <input
    name="email"
    type="email"
    placeholder="البريد الإلكتروني"
    required>

    <input
    name="password"
    type="password"
    placeholder="كلمة المرور"
    required>

    <input
    name="confirm"
    type="password"
    placeholder="تأكيد كلمة المرور"
    required>

    <button type="submit">إنشاء الحساب</button>

    </form>

    <p>
    <a href="/login">لديك حساب؟ تسجيل الدخول</a>
    </p>
    """

    return render_template_string(
        PAGE,
        title="إنشاء حساب جديد",
        content=content,
        message=message
    )


# ==========================================
# إرسال رمز التحقق بعد تسجيل الدخول
# ==========================================

def send_login_otp():

    user_id = session["pending_user"]

    with connect_db() as conn:

        user = conn.execute("""
            SELECT email
            FROM users
            WHERE id = %s
        """, (user_id,)).fetchone()

    if not user or not user["email"]:
        return redirect(url_for("add_email"))

    otp = str(
        secrets.randbelow(1000000)
    ).zfill(6)

    try:

        send_otp(user["email"], otp)

        save_otp(user_id, otp)

        session["otp_sent"] = True
        session["otp_email"] = mask_email(user["email"])
        session["last_otp_sent"] = int(time.time())

        return redirect(url_for("verify"))

    except Exception as error:

        print("تعذر إرسال البريد الإلكتروني:", error)

        return render_template_string(
            PAGE,
            title="تعذر إرسال الرمز",
            content="""
            <p>لم نتمكن من إرسال رمز التحقق.</p>
            <p>تأكد من إعدادات Brevo والبريد المرسل.</p>
            <p><a href="/login">العودة لتسجيل الدخول</a></p>
            """,
            message="فشل إرسال البريد الإلكتروني"
        )


# ==========================================
# إضافة بريد للحسابات القديمة
# ==========================================

@app.route("/add_email", methods=["GET", "POST"])
def add_email():

    if "pending_user" not in session:
        return redirect(url_for("login"))

    message = ""

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        if (
            "@" not in email
            or "." not in email.split("@")[-1]
        ):

            message = "أدخل بريداً إلكترونياً صحيحاً"

        else:

            with connect_db() as conn:

                conn.execute("""
                    UPDATE users
                    SET email = %s
                    WHERE id = %s
                """, (
                    email,
                    session["pending_user"]
                ))

            return send_login_otp()

    content = """
    <p>أضف بريدك الإلكتروني لاستقبال رمز التحقق.</p>

    <form method="POST">

    <input
    name="email"
    type="email"
    placeholder="البريد الإلكتروني"
    required>

    <button type="submit">حفظ البريد والمتابعة</button>

    </form>
    """

    return render_template_string(
        PAGE,
        title="إضافة البريد الإلكتروني",
        content=content,
        message=message
    )


# ==========================================
# تسجيل الدخول
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    message = ""

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        with connect_db() as conn:

            user = conn.execute("""
                SELECT *
                FROM users
                WHERE username = %s
            """, (username,)).fetchone()

        if user and verify_password(
            password,
            user["password_hash"]
        ):

            session.clear()
            session["pending_user"] = user["id"]

            if not user["email"]:
                return redirect(url_for("add_email"))

            return send_login_otp()

        message = "اسم المستخدم أو كلمة المرور غير صحيحة"

    content = """
    <form method="POST">

    <input
    name="username"
    placeholder="اسم المستخدم"
    required>

    <input
    name="password"
    type="password"
    placeholder="كلمة المرور"
    required>

    <button type="submit">تسجيل الدخول</button>

    </form>

    <p>
    <a href="/">إنشاء حساب جديد</a>
    </p>
    """

    return render_template_string(
        PAGE,
        title="تسجيل الدخول",
        content=content,
        message=message
    )


# ==========================================
# صفحة التحقق الثنائي
# ==========================================

@app.route("/verify", methods=["GET", "POST"])
def verify():

    if (
        "pending_user" not in session
        or not session.get("otp_sent")
    ):
        return redirect(url_for("login"))

    message = session.pop("notice", "")

    user_id = session["pending_user"]
    now = int(time.time())

    with connect_db() as conn:

        record = conn.execute("""
            SELECT attempts, locked_until
            FROM otp_attempts
            WHERE user_id = %s
        """, (user_id,)).fetchone()

        if record and record["locked_until"] > now:

            remaining = record["locked_until"] - now

            message = (
                f"تم إيقاف المحاولات مؤقتاً. "
                f"حاول بعد {remaining} ثانية."
            )

        else:

            if record and record["locked_until"] > 0:

                conn.execute("""
                    DELETE FROM otp_attempts
                    WHERE user_id = %s
                """, (user_id,))

                record = None

            if request.method == "POST":

                entered_otp = request.form.get(
                    "otp", ""
                ).strip()

                saved = conn.execute("""
                    SELECT otp_hash, expires_at
                    FROM email_otps
                    WHERE user_id = %s
                """, (user_id,)).fetchone()

                valid = False

                if (
                    entered_otp.isdigit()
                    and len(entered_otp) == 6
                    and saved
                    and saved["expires_at"] >= now
                ):

                    entered_hash = hashlib.sha256(
                        f"{user_id}:{entered_otp}:{saved['expires_at']}".encode()
                    ).hexdigest()

                    valid = secrets.compare_digest(
                        entered_hash,
                        saved["otp_hash"]
                    )

                if valid:

                    conn.execute("""
                        DELETE FROM email_otps
                        WHERE user_id = %s
                    """, (user_id,))

                    conn.execute("""
                        DELETE FROM otp_attempts
                        WHERE user_id = %s
                    """, (user_id,))

                    session.clear()
                    session["user_id"] = user_id

                    return redirect(url_for("dashboard"))

                else:

                    attempts = (
                        record["attempts"] if record else 0
                    )

                    attempts += 1

                    locked_until = (
                        now + 300 if attempts >= 5 else 0
                    )

                    conn.execute("""
                        INSERT INTO otp_attempts
                        (user_id, attempts, locked_until)
                        VALUES (%s, %s, %s)
                        ON CONFLICT (user_id)
                        DO UPDATE SET
                            attempts = EXCLUDED.attempts,
                            locked_until = EXCLUDED.locked_until
                    """, (
                        user_id,
                        attempts,
                        locked_until
                    ))

                    if attempts >= 5:

                        message = (
                            "تجاوزت 5 محاولات. "
                            "تم إيقاف التحقق لمدة 5 دقائق."
                        )

                    else:

                        message = (
                            "الرمز غير صحيح أو انتهت صلاحيته. "
                            f"المحاولات المتبقية: {5 - attempts}"
                        )

        saved = conn.execute("""
            SELECT expires_at
            FROM email_otps
            WHERE user_id = %s
        """, (user_id,)).fetchone()

    if saved:

        remaining_time = max(
            0, saved["expires_at"] - int(time.time())
        )

    else:

        remaining_time = 0

    safe_email = html.escape(
        session.get("otp_email", "")
    )

    content = f"""
    <p>تم إرسال رمز التحقق إلى بريدك الإلكتروني:</p>

    <div class="email">{safe_email}</div>

    <p>أدخل الرمز المكون من 6 أرقام.</p>

    <div class="timer">
    الوقت المتبقي:
    <span id="timer">{remaining_time}</span>
    ثانية
    </div>

    <form method="POST">

    <input
    name="otp"
    inputmode="numeric"
    maxlength="6"
    placeholder="أدخل رمز OTP"
    required>

    <button type="submit">تحقق</button>

    </form>

    <form method="POST" action="/resend">

    <button type="submit">
    إعادة إرسال رمز التحقق
    </button>

    </form>

    <script>
    let remaining = {remaining_time};

    const timer = document.getElementById("timer");

    function updateTimer() {{
        timer.textContent = remaining;

        if (remaining > 0) {{
            remaining--;
            setTimeout(updateTimer, 1000);
        }} else {{
            timer.textContent = "انتهت الصلاحية";
        }}
    }}

    updateTimer();
    </script>
    """

    return render_template_string(
        PAGE,
        title="التحقق الثنائي",
        content=content,
        message=message
    )


# ==========================================
# إعادة إرسال رمز التحقق
# ==========================================

@app.route("/resend", methods=["POST"])
def resend_otp():

    if "pending_user" not in session:
        return redirect(url_for("login"))

    now = int(time.time())

    last_sent = session.get(
        "last_otp_sent", 0
    )

    remaining = 60 - (now - last_sent)

    if remaining > 0:

        session["notice"] = (
            f"انتظر {remaining} ثانية قبل إعادة الإرسال."
        )

        return redirect(url_for("verify"))

    return send_login_otp()


# ==========================================
# لوحة التحكم
# ==========================================

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template_string(
        PAGE,
        title="لوحة التحكم",
        content="""
        <h3>تم تسجيل الدخول بنجاح</h3>

        <p>اجتازت عملية التحقق الثنائي.</p>

        <a href="/logout">تسجيل الخروج</a>
        """,
        message="مرحباً بك في النظام"
    )


# ==========================================
# تسجيل الخروج
# ==========================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# ==========================================
# صفحة فحص حالة التطبيق
# ==========================================

@app.route("/health")
def health():

    return {
        "status": "ok",
        "application": "TwoFactorAuth"
    }, 200


# ==========================================
# تشغيل التطبيق
# ==========================================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
