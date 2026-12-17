
import os
import json
import secrets
import urllib.request
import urllib.error
from datetime import date, datetime, timedelta
from functools import wraps
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from zoneinfo import ZoneInfo

import psycopg2
from psycopg2.extras import RealDictCursor

from flask import (
    Flask,
    render_template,
    render_template_string,
    request,
    jsonify,
    redirect,
    url_for,
    Response,
    stream_with_context,
    session
)

from dotenv import load_dotenv
from werkzeug.security import check_password_hash, generate_password_hash
from google import genai
from google.genai import types

# ==========================================
# KONFIGURASI APLIKASI
# ==========================================

load_dotenv(override=True)

app = Flask(__name__)

app.secret_key = os.getenv(
    "SECRET_KEY",
    "ganti-dengan-secret-key-yang-panjang-dan-acak"
)

app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

ZONA_WAKTU = ZoneInfo("Asia/Jakarta")

GEMINI_CLIENT = None


# ==========================================
# PENGIRIMAN EMAIL OTP MELALUI BREVO API
# ==========================================

def kirim_email_otp_brevo(email_tujuan, nama_admin, kode_otp):
    api_key = os.getenv("BREVO_API_KEY", "").strip()
    email_pengirim = os.getenv("BREVO_SENDER_EMAIL", "").strip()
    nama_pengirim = os.getenv(
        "BREVO_SENDER_NAME",
        "Smart Waste Management"
    ).strip()

    if not api_key or not email_pengirim:
        raise ValueError(
            "BREVO_API_KEY dan BREVO_SENDER_EMAIL belum diatur."
        )

    isi_email = (
        f"Halo {nama_admin},\n\n"
        "Kode OTP untuk mengatur ulang password Admin "
        "Smart Waste Management adalah:\n\n"
        f"{kode_otp}\n\n"
        "Kode berlaku selama 5 menit dan hanya dapat digunakan satu kali. "
        "Jangan berikan kode ini kepada siapa pun.\n\n"
        "Jika Anda tidak meminta reset password, abaikan email ini.\n\n"
        "Smart Waste Management"
    )

    data_email = {
        "sender": {
            "name": nama_pengirim,
            "email": email_pengirim
        },
        "to": [
            {"email": email_tujuan, "name": nama_admin}
        ],
        "subject": "Kode OTP Reset Password - WasteManage",
        "textContent": isi_email
    }

    permintaan = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(data_email).encode("utf-8"),
        headers={
            "accept": "application/json",
            "api-key": api_key,
            "content-type": "application/json"
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(permintaan, timeout=20) as respons:
            hasil = json.loads(respons.read().decode("utf-8"))
            if not hasil.get("messageId"):
                raise RuntimeError(
                    "Brevo tidak mengembalikan ID pesan email."
                )
            return hasil
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"Brevo API menolak pengiriman email (HTTP {error.code}): {detail}"
        ) from error


# ==========================================
# SISTEM LOGIN ADMIN
# ==========================================

def admin_required(view_function):
    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        if not session.get("admin_id"):
            return redirect(url_for("login", next=request.path))
        return view_function(*args, **kwargs)
    return wrapped_view


def aman_redirect_tujuan(target):
    if target and target.startswith("/") and not target.startswith("//"):
        return target
    return url_for("dashboard")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin_id"):
        return redirect(url_for("dashboard"))

    pesan_error = None

    if request.method == "POST":
        identitas = request.form.get("identitas", "").strip()
        password = request.form.get("password", "")
        tujuan = request.form.get("next", "")

        if not identitas or not password:
            pesan_error = "Username/email dan password wajib diisi."
        else:
            conn = get_db()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                    cursor.execute("""
                        SELECT id, username, email, password_hash
                        FROM admin_users
                        WHERE LOWER(username) = LOWER(%s)
                           OR LOWER(email) = LOWER(%s)
                        LIMIT 1
                    """, (identitas, identitas))
                    admin = cursor.fetchone()
            finally:
                conn.close()

            if admin and check_password_hash(admin["password_hash"], password):
                session.clear()
                session["admin_id"] = admin["id"]
                session["admin_username"] = admin["username"]
                session.permanent = True
                return redirect(aman_redirect_tujuan(tujuan))

            pesan_error = "Username/email atau password tidak sesuai."

    return render_template_string("""
<!DOCTYPE html>
<html lang="id"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Login Admin | WasteManage</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;font-family:Arial,sans-serif;background:linear-gradient(135deg,#123c2b,#28734e)}
.login-box{width:100%;max-width:420px;padding:35px;background:white;border-radius:18px;box-shadow:0 15px 45px #0003}.logo{text-align:center;font-size:42px}h1{text-align:center;color:#174b35;font-size:25px;margin:10px 0 8px}.subtitle{text-align:center;color:#718078;font-size:13px;margin-bottom:28px}label{display:block;margin-bottom:8px;font-size:13px;font-weight:bold;color:#34483b}input{width:100%;padding:13px;border:1px solid #dce5de;border-radius:9px;margin-bottom:18px;font-size:14px}button{width:100%;padding:14px;border:0;border-radius:9px;background:#174b35;color:white;font-size:15px;font-weight:bold;cursor:pointer}.error{padding:12px;margin-bottom:18px;border-radius:8px;color:#a52828;background:#fff0f0;font-size:13px}.back{display:block;text-align:center;margin-top:20px;color:#28734e;text-decoration:none;font-size:13px}
</style></head><body><div class="login-box"><div class="logo">♻️</div><h1>Login Admin</h1><div class="subtitle">Smart Waste Management</div>
{% if request.args.get('reset') == 'success' %}<div class="error" style="color:#176b49;background:#eaf8ef;">Password berhasil diperbarui. Silakan login dengan password baru.</div>{% endif %}
{% if pesan_error %}<div class="error">{{ pesan_error }}</div>{% endif %}
<form method="POST"><input type="hidden" name="next" value="{{ next }}"><label>Username atau Email</label><input type="text" name="identitas" placeholder="Masukkan username atau email" required autofocus><label>Password</label><input type="password" name="password" placeholder="Masukkan password" required><button type="submit">Masuk sebagai Admin</button></form><a href="{{ url_for('lupa_password') }}" class="back">Lupa Password?</a><a href="/" class="back">Kembali ke halaman utama</a></div></body></html>
    """, pesan_error=pesan_error, next=request.args.get("next", ""))


@app.route("/lupa-password", methods=["GET", "POST"])
def lupa_password():
    pesan = None
    jenis_pesan = "info"

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not email:
            pesan = "Masukkan alamat email Admin terlebih dahulu."
            jenis_pesan = "error"
        else:
            conn = get_db()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                    cursor.execute("""
                        SELECT id, username, email
                        FROM admin_users
                        WHERE LOWER(email) = LOWER(%s)
                        LIMIT 1
                    """, (email,))
                    admin = cursor.fetchone()

                    if admin:
                        cursor.execute("""
                            SELECT requested_at
                            FROM admin_password_resets
                            WHERE admin_id = %s
                        """, (admin["id"],))
                        reset_lama = cursor.fetchone()

                        if reset_lama and reset_lama["requested_at"]:
                            cursor.execute("""
                                SELECT (CURRENT_TIMESTAMP - %s) < INTERVAL '60 seconds'
                                    AS terlalu_cepat
                            """, (reset_lama["requested_at"],))
                            batas = cursor.fetchone()
                            if batas["terlalu_cepat"]:
                                pesan = "Silakan tunggu 60 detik sebelum meminta kode OTP baru."
                                jenis_pesan = "error"

                        if not pesan:
                            kode_otp = f"{secrets.randbelow(1000000):06d}"
                            cursor.execute("""
                                INSERT INTO admin_password_resets
                                    (admin_id, otp_hash, expires_at, requested_at, attempts)
                                VALUES (%s, %s, CURRENT_TIMESTAMP + INTERVAL '5 minutes', CURRENT_TIMESTAMP, 0)
                                ON CONFLICT (admin_id) DO UPDATE SET
                                    otp_hash = EXCLUDED.otp_hash,
                                    expires_at = EXCLUDED.expires_at,
                                    requested_at = EXCLUDED.requested_at,
                                    attempts = 0
                            """, (admin["id"], generate_password_hash(kode_otp)))
                            conn.commit()

                            api_key_brevo = os.getenv("BREVO_API_KEY", "").strip()
                            email_pengirim_brevo = os.getenv("BREVO_SENDER_EMAIL", "").strip()

                            if not api_key_brevo or not email_pengirim_brevo:
                                pesan = (
                                    "Pengaturan email Brevo belum lengkap. "
                                    "Isi BREVO_API_KEY dan BREVO_SENDER_EMAIL "
                                    "di Environment Variables."
                                )
                                jenis_pesan = "error"
                                with conn.cursor() as cursor:
                                    cursor.execute(
                                        "DELETE FROM admin_password_resets WHERE admin_id = %s",
                                        (admin["id"],)
                                    )
                                conn.commit()
                            else:
                                try:
                                    kirim_email_otp_brevo(
                                        admin["email"],
                                        admin["username"],
                                        kode_otp
                                    )
                                    session["reset_admin_id"] = admin["id"]
                                    session["reset_otp_verified"] = False
                                    pesan = (
                                        "Kode OTP sudah dikirim ke email Admin yang terdaftar. "
                                        "Periksa juga folder Spam."
                                    )
                                    jenis_pesan = "success"
                                except Exception:
                                    with conn.cursor() as cursor:
                                        cursor.execute(
                                            "DELETE FROM admin_password_resets WHERE admin_id = %s",
                                            (admin["id"],)
                                        )
                                    conn.commit()
                                    app.logger.exception(
                                        "Gagal mengirim OTP melalui Brevo API"
                                    )
                                    pesan = (
                                        "Email OTP gagal dikirim melalui Brevo. "
                                        "Periksa API Key dan alamat pengirim yang sudah diverifikasi."
                                    )
                                    jenis_pesan = "error"
                    else:
                        # Pesan tidak mengungkap apakah alamat email terdaftar.
                        pesan = "Jika email tersebut terdaftar, instruksi OTP akan dikirim. Periksa kotak masuk dan Spam."
                        jenis_pesan = "info"
            finally:
                conn.close()

    tahap_otp = bool(session.get("reset_admin_id")) and not session.get("reset_otp_verified")
    return render_template_string("""
<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Lupa Password | WasteManage</title><style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;font-family:Arial,sans-serif;background:linear-gradient(135deg,#123c2b,#28734e)}
.box{width:100%;max-width:430px;padding:34px;background:#fff;border-radius:18px;box-shadow:0 15px 45px #0003}.logo{text-align:center;font-size:40px}h1{text-align:center;color:#174b35;font-size:24px;margin:10px 0}.sub{text-align:center;color:#718078;font-size:13px;line-height:1.6;margin-bottom:24px}label{display:block;margin-bottom:8px;font-size:13px;font-weight:bold;color:#34483b}input{width:100%;padding:13px;border:1px solid #dce5de;border-radius:9px;margin-bottom:18px;font-size:15px}button{width:100%;padding:14px;border:0;border-radius:9px;background:#174b35;color:white;font-size:15px;font-weight:bold;cursor:pointer}.msg{padding:12px;margin-bottom:18px;border-radius:8px;font-size:13px;line-height:1.5}.success{background:#eaf8ef;color:#176b49}.error{background:#fff0f0;color:#a52828}.info{background:#eef5ff;color:#2457a6}.back{display:block;text-align:center;margin-top:18px;color:#28734e;text-decoration:none;font-size:13px}
</style></head><body><div class="box"><div class="logo">♻️</div><h1>{{ 'Verifikasi Kode OTP' if tahap_otp else 'Lupa Password' }}</h1><div class="sub">{{ 'Masukkan kode 6 digit yang dikirim ke email Admin. Kode berlaku 5 menit.' if tahap_otp else 'Masukkan email yang terdaftar pada akun Administrator.' }}</div>
{% if pesan %}<div class="msg {{ jenis_pesan }}">{{ pesan }}</div>{% endif %}
{% if tahap_otp %}<form method="POST" action="{{ url_for('verifikasi_otp') }}"><label>Kode OTP</label><input name="otp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="Masukkan 6 digit OTP" required autofocus><button type="submit">Verifikasi OTP</button></form>{% else %}<form method="POST"><label>Email Admin</label><input type="email" name="email" placeholder="Email yang terdaftar" required autofocus><button type="submit">Kirim Kode OTP</button></form>{% endif %}
<a href="{{ url_for('login') }}" class="back">Kembali ke Login</a></div></body></html>
    """, pesan=pesan, jenis_pesan=jenis_pesan, tahap_otp=tahap_otp)


@app.route("/verifikasi-otp", methods=["POST"])
def verifikasi_otp():
    admin_id = session.get("reset_admin_id")
    otp = request.form.get("otp", "").strip()
    if not admin_id or not otp.isdigit() or len(otp) != 6:
        return redirect(url_for("lupa_password"))

    conn = get_db()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cursor:
            cursor.execute("""
                SELECT otp_hash, expires_at, attempts,
                       (expires_at > CURRENT_TIMESTAMP) AS masih_berlaku
                FROM admin_password_resets
                WHERE admin_id = %s
            """, (admin_id,))
            data_otp = cursor.fetchone()

            if not data_otp or not data_otp["masih_berlaku"] or data_otp["attempts"] >= 5:
                cursor.execute("DELETE FROM admin_password_resets WHERE admin_id = %s", (admin_id,))
                conn.commit()
                session.pop("reset_admin_id", None)
                session.pop("reset_otp_verified", None)
                return render_template_string("<p>Kode OTP sudah kedaluwarsa atau batas percobaan habis. <a href='/lupa-password'>Minta kode baru</a>.</p>"), 400

            if not check_password_hash(data_otp["otp_hash"], otp):
                cursor.execute("UPDATE admin_password_resets SET attempts = attempts + 1 WHERE admin_id = %s", (admin_id,))
                conn.commit()
                return render_template_string("<p>Kode OTP salah. <a href='/lupa-password'>Coba lagi</a>.</p>"), 400

            session["reset_otp_verified"] = True
            return redirect(url_for("reset_password"))
    finally:
        conn.close()


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    admin_id = session.get("reset_admin_id")
    if not admin_id or not session.get("reset_otp_verified"):
        return redirect(url_for("lupa_password"))

    pesan_error = None
    if request.method == "POST":
        password_baru = request.form.get("password_baru", "")
        konfirmasi = request.form.get("konfirmasi", "")
        if len(password_baru) < 8:
            pesan_error = "Password baru minimal 8 karakter."
        elif password_baru != konfirmasi:
            pesan_error = "Konfirmasi password tidak sama."
        else:
            conn = get_db()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                    cursor.execute("""
                        SELECT 1 FROM admin_password_resets
                        WHERE admin_id = %s AND expires_at > CURRENT_TIMESTAMP
                    """, (admin_id,))
                    otp_masih_berlaku = cursor.fetchone()
                    if not otp_masih_berlaku:
                        pesan_error = "Waktu verifikasi OTP sudah habis. Silakan minta OTP baru."
                    else:
                        cursor.execute("""
                            UPDATE admin_users
                            SET password_hash = %s
                            WHERE id = %s
                        """, (generate_password_hash(password_baru), admin_id))
                        cursor.execute("DELETE FROM admin_password_resets WHERE admin_id = %s", (admin_id,))
                        conn.commit()
                        session.pop("reset_admin_id", None)
                        session.pop("reset_otp_verified", None)
                        return redirect(url_for("login", reset="success"))
            finally:
                conn.close()

    return render_template_string("""
<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>Password Baru | WasteManage</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;font-family:Arial,sans-serif;background:linear-gradient(135deg,#123c2b,#28734e)}.box{width:100%;max-width:430px;padding:34px;background:white;border-radius:18px;box-shadow:0 15px 45px #0003}.logo{text-align:center;font-size:40px}h1{text-align:center;color:#174b35;font-size:24px}p{text-align:center;color:#718078;font-size:13px;margin-bottom:24px}label{display:block;margin-bottom:8px;font-size:13px;font-weight:bold;color:#34483b}input{width:100%;padding:13px;border:1px solid #dce5de;border-radius:9px;margin-bottom:18px;font-size:15px}button{width:100%;padding:14px;border:0;border-radius:9px;background:#174b35;color:white;font-size:15px;font-weight:bold;cursor:pointer}.error{padding:12px;margin-bottom:18px;border-radius:8px;color:#a52828;background:#fff0f0;font-size:13px}</style></head><body><div class="box"><div class="logo">♻️</div><h1>Buat Password Baru</h1><p>Gunakan password minimal 8 karakter.</p>{% if pesan_error %}<div class="error">{{ pesan_error }}</div>{% endif %}<form method="POST"><label>Password Baru</label><input type="password" name="password_baru" minlength="8" required><label>Konfirmasi Password Baru</label><input type="password" name="konfirmasi" minlength="8" required><button type="submit">Simpan Password Baru</button></form></div></body></html>
    """, pesan_error=pesan_error)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("dashboard"))


# ==========================================
# CLIENT GEMINI
# ==========================================

def get_gemini_client():
    global GEMINI_CLIENT

    api_key = os.getenv("GEMINI_API_KEY")

    if not api_key:
        raise ValueError(
            "GEMINI_API_KEY belum diatur di file .env"
        )

    if GEMINI_CLIENT is None:
        GEMINI_CLIENT = genai.Client(api_key=api_key)

    return GEMINI_CLIENT


# ==========================================
# KONEKSI DATABASE NEON
# ==========================================

def get_db():
    database_url = os.getenv("DATABASE_URL")

    if not database_url:
        raise ValueError(
            "DATABASE_URL belum diatur di file .env"
        )

    return psycopg2.connect(database_url)


# ==========================================
# PENGELOLAAN PERIODE
# ==========================================

def tanggal_sekarang():
    return datetime.now(ZONA_WAKTU).date()


def periode_mingguan(tanggal):
    awal = tanggal - timedelta(days=tanggal.weekday())
    akhir = awal + timedelta(days=6)

    return awal, akhir


def periode_bulanan(tanggal):
    awal = tanggal.replace(day=1)

    if tanggal.month == 12:
        akhir = date(tanggal.year + 1, 1, 1)
    else:
        akhir = date(tanggal.year, tanggal.month + 1, 1)

    return awal, akhir


def periode_tahunan(tanggal):
    awal = date(tanggal.year, 1, 1)
    akhir = date(tanggal.year + 1, 1, 1)

    return awal, akhir


def nama_bulan(bulan):
    daftar_bulan = [
        "",
        "Januari",
        "Februari",
        "Maret",
        "April",
        "Mei",
        "Juni",
        "Juli",
        "Agustus",
        "September",
        "Oktober",
        "November",
        "Desember"
    ]

    return daftar_bulan[bulan]


# ==========================================
# RETENSI DATA
# ARSIP TIDAK DIHAPUS OTOMATIS
# ==========================================

def hapus_data_kedaluwarsa():
    print(
        "Penghapusan otomatis dinonaktifkan. "
        "Seluruh arsip transaksi tetap disimpan."
    )


@app.before_request
def pemeriksaan_retensi_data():
    return


# ==========================================
# MEMBUAT DAN MEMPERBARUI TABEL DATABASE
# ==========================================

def init_db():
    conn = get_db()

    try:
        with conn.cursor() as cursor:

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS admin_password_resets (
                    admin_id BIGINT PRIMARY KEY,
                    otp_hash TEXT NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL,
                    requested_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    attempts INTEGER NOT NULL DEFAULT 0
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS nasabah (
                    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    nama TEXT NOT NULL,
                    alamat TEXT,
                    no_hp TEXT,
                    tanggal_daftar DATE NOT NULL DEFAULT CURRENT_DATE
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS transaksi_setoran (
                    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    nasabah_id BIGINT NOT NULL
                        REFERENCES nasabah(id) ON DELETE RESTRICT,
                    tanggal DATE NOT NULL DEFAULT CURRENT_DATE,
                    jenis_sampah TEXT,
                    berat NUMERIC(12, 3),
                    harga_per_kg NUMERIC(12, 2),
                    total_setoran NUMERIC(14, 2) NOT NULL DEFAULT 0,
                    total_berat NUMERIC(12, 3),
                    keterangan TEXT,
                    dibuat_pada TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)

            cursor.execute("""
                ALTER TABLE transaksi_setoran
                ALTER COLUMN jenis_sampah DROP NOT NULL
            """)

            cursor.execute("""
                ALTER TABLE transaksi_setoran
                ALTER COLUMN berat DROP NOT NULL
            """)

            cursor.execute("""
                ALTER TABLE transaksi_setoran
                ALTER COLUMN harga_per_kg DROP NOT NULL
            """)

            cursor.execute("""
                ALTER TABLE transaksi_setoran
                ADD COLUMN IF NOT EXISTS total_berat NUMERIC(12, 3)
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS detail_transaksi_setoran (
                    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
                    transaksi_id BIGINT NOT NULL
                        REFERENCES transaksi_setoran(id) ON DELETE CASCADE,
                    jenis_sampah TEXT NOT NULL,
                    berat NUMERIC(12, 3) NOT NULL CHECK (berat > 0),
                    harga_per_kg NUMERIC(12, 2) NOT NULL
                        CHECK (harga_per_kg > 0),
                    subtotal NUMERIC(14, 2) NOT NULL CHECK (subtotal > 0),
                    legacy_transaksi_id BIGINT UNIQUE
                )
            """)

            # Migrasi transaksi lama ke tabel rincian.
            cursor.execute("""
                INSERT INTO detail_transaksi_setoran (
                    transaksi_id,
                    jenis_sampah,
                    berat,
                    harga_per_kg,
                    subtotal,
                    legacy_transaksi_id
                )
                SELECT
                    t.id,
                    t.jenis_sampah,
                    t.berat,
                    t.harga_per_kg,
                    t.total_setoran,
                    t.id
                FROM transaksi_setoran t
                WHERE t.jenis_sampah IS NOT NULL
                  AND t.berat IS NOT NULL
                  AND t.harga_per_kg IS NOT NULL
                  AND t.berat > 0
                  AND t.harga_per_kg > 0
                  AND t.total_setoran > 0
                  AND NOT EXISTS (
                      SELECT 1
                      FROM detail_transaksi_setoran d
                      WHERE d.legacy_transaksi_id = t.id
                  )
            """)

            cursor.execute("""
                UPDATE transaksi_setoran t
                SET total_berat = (
                    SELECT COALESCE(SUM(d.berat), 0)
                    FROM detail_transaksi_setoran d
                    WHERE d.transaksi_id = t.id
                )
                WHERE total_berat IS NULL
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_transaksi_tanggal
                ON transaksi_setoran(tanggal)
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_transaksi_nasabah
                ON transaksi_setoran(nasabah_id)
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_detail_transaksi_id
                ON detail_transaksi_setoran(transaksi_id)
            """)

        conn.commit()

        print("Database berhasil diperiksa.")

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ==========================================
# MEMBACA RINCIAN TRANSAKSI
# ==========================================

def ambil_detail_transaksi():
    jenis_list = request.form.getlist("jenis_sampah[]")
    berat_list = request.form.getlist("berat[]")
    harga_list = request.form.getlist("harga_per_kg[]")

    if not jenis_list:
        raise ValueError(
            "Minimal harus ada satu jenis sampah."
        )

    if not (
        len(jenis_list)
        == len(berat_list)
        == len(harga_list)
    ):
        raise ValueError(
            "Jumlah rincian transaksi tidak sesuai."
        )

    detail_sampah = []

    total_berat = Decimal("0")
    total_setoran = Decimal("0")

    for jenis, berat_input, harga_input in zip(
        jenis_list,
        berat_list,
        harga_list
    ):

        jenis = jenis.strip()

        if not jenis:
            raise ValueError(
                "Jenis sampah wajib diisi."
            )

        try:
            berat = Decimal(berat_input)
            harga = Decimal(harga_input)
        except (InvalidOperation, TypeError):
            raise ValueError(
                "Berat dan harga harus berupa angka."
            )

        if (
            not berat.is_finite()
            or not harga.is_finite()
            or berat <= 0
            or harga <= 0
        ):
            raise ValueError(
                "Berat dan harga harus lebih dari nol."
            )

        berat = berat.quantize(
            Decimal("0.001"),
            rounding=ROUND_HALF_UP
        )

        harga = harga.quantize(
            Decimal("0.01"),
            rounding=ROUND_HALF_UP
        )

        subtotal = (
            berat * harga
        ).quantize(
            Decimal("0.01"),
            rounding=ROUND_HALF_UP
        )

        detail_sampah.append({
            "jenis": jenis,
            "berat": berat,
            "harga": harga,
            "subtotal": subtotal
        })

        total_berat += berat
        total_setoran += subtotal

    total_berat = total_berat.quantize(
        Decimal("0.001"),
        rounding=ROUND_HALF_UP
    )

    total_setoran = total_setoran.quantize(
        Decimal("0.01"),
        rounding=ROUND_HALF_UP
    )

    return detail_sampah, total_berat, total_setoran


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/")
def dashboard():
    conn = get_db()

    try:
        with conn.cursor(
            cursor_factory=RealDictCursor
        ) as cursor:

            cursor.execute("""
                SELECT
                    COALESCE(SUM(d.berat), 0) AS total_sampah,

                    COALESCE(SUM(
                        CASE
                            WHEN LOWER(TRIM(d.jenis_sampah)) = 'organik'
                            THEN d.berat
                            ELSE 0
                        END
                    ), 0) AS organik,

                    COALESCE(SUM(
                        CASE
                            WHEN LOWER(TRIM(d.jenis_sampah)) = 'anorganik'
                            THEN d.berat
                            ELSE 0
                        END
                    ), 0) AS anorganik,

                    COALESCE(SUM(
                        CASE
                            WHEN LOWER(TRIM(d.jenis_sampah)) = 'b3'
                            THEN d.berat
                            ELSE 0
                        END
                    ), 0) AS b3

                FROM detail_transaksi_setoran d
            """)

            statistik = cursor.fetchone()

        halaman = render_template(
            "index.html",
            statistik=statistik
        )

        # Tombol Masuk/Logout ditampilkan di Dashboard, di samping profil.
        if session.get("admin_id"):
            kontrol_akun = """
            <form method="POST" action="/logout" class="dashboard-auth-form">
                <button type="submit" class="dashboard-auth-button logout-button">Logout</button>
            </form>
            """
        else:
            kontrol_akun = """
            <a href="/login" class="dashboard-auth-button login-button">Masuk Admin</a>
            """

        tambahan_dashboard = f'''
<style>
.dashboard-auth-form{{margin:0;}}
.dashboard-auth-button{{display:inline-flex;align-items:center;justify-content:center;padding:10px 16px;border:0;border-radius:10px;text-decoration:none;font-size:13px;font-weight:700;cursor:pointer;white-space:nowrap;}}
.logout-button{{background:#fff0f0;color:#b42318;}}
.login-button{{background:#176b49;color:#fff;}}
.dashboard-auth-button:hover{{filter:brightness(.96);}}
.admin-info{{gap:12px;flex-wrap:wrap;}}
</style>
<script>
document.addEventListener('DOMContentLoaded', function() {{
    const akun = document.querySelector('.admin-info');
    const kontrol = `{kontrol_akun.strip()}`;
    if (akun) {{
        const nama = akun.querySelector('strong');
        const keterangan = akun.querySelector('small');
        const avatar = akun.querySelector('.admin-avatar');
        if (nama) nama.textContent = {'"Administrator"' if session.get("admin_id") else '"Pengunjung"'};
        if (keterangan) keterangan.textContent = {'"Pengelola Sistem"' if session.get("admin_id") else '"Akses Publik"'};
        if (avatar && !{str(bool(session.get("admin_id"))).lower()}) avatar.textContent = 'P';
        akun.insertAdjacentHTML('beforeend', kontrol);
    }} else {{
        const topbar = document.querySelector('.topbar');
        if (topbar) topbar.insertAdjacentHTML('beforeend', kontrol);
    }}
}});
</script>
'''

        if "</body>" in halaman:
            halaman = halaman.replace("</body>", tambahan_dashboard + "\n</body>", 1)
        else:
            halaman += tambahan_dashboard

        return halaman

    finally:
        conn.close()


# ==========================================
# DATA NASABAH
# ==========================================

@app.route("/nasabah", methods=["GET", "POST"])
@admin_required
def data_nasabah():
    conn = get_db()

    try:
        with conn.cursor(
            cursor_factory=RealDictCursor
        ) as cursor:

            if request.method == "POST":

                nama = request.form.get(
                    "nama", ""
                ).strip()

                alamat = request.form.get(
                    "alamat", ""
                ).strip()

                no_hp = request.form.get(
                    "no_hp", ""
                ).strip()

                if not nama:
                    return (
                        "Nama nasabah wajib diisi.",
                        400
                    )

                cursor.execute("""
                    INSERT INTO nasabah (
                        nama,
                        alamat,
                        no_hp
                    )
                    VALUES (%s, %s, %s)
                """, (
                    nama,
                    alamat,
                    no_hp
                ))

                conn.commit()

                return redirect(
                    url_for("data_nasabah")
                )

            cursor.execute("""
                SELECT *
                FROM nasabah
                ORDER BY id DESC
            """)

            data = cursor.fetchall()

        return render_template(
            "nasabah.html",
            data=data
        )

    finally:
        conn.close()


# ==========================================
# EDIT DATA NASABAH
# ==========================================

@app.route(
    "/edit-nasabah/<int:id>",
    methods=["POST"]
)
@admin_required
def edit_nasabah(id):
    nama = request.form.get(
        "nama", ""
    ).strip()

    alamat = request.form.get(
        "alamat", ""
    ).strip()

    no_hp = request.form.get(
        "no_hp", ""
    ).strip()

    if not nama:
        return "Nama nasabah wajib diisi.", 400

    conn = get_db()

    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                UPDATE nasabah
                SET nama = %s,
                    alamat = %s,
                    no_hp = %s
                WHERE id = %s
            """, (
                nama,
                alamat,
                no_hp,
                id
            ))

            if cursor.rowcount == 0:
                return "Nasabah tidak ditemukan.", 404

        conn.commit()

        return redirect(
            url_for("data_nasabah")
        )

    finally:
        conn.close()


# ==========================================
# HAPUS DATA NASABAH
# ==========================================

@app.route(
    "/hapus-nasabah/<int:id>",
    methods=["POST"]
)
@admin_required
def hapus_nasabah(id):
    conn = get_db()

    try:
        with conn.cursor() as cursor:

            cursor.execute("""
                SELECT COUNT(*)
                FROM transaksi_setoran
                WHERE nasabah_id = %s
            """, (id,))

            jumlah_transaksi = cursor.fetchone()[0]

            if jumlah_transaksi > 0:
                return (
                    "Nasabah tidak dapat dihapus karena "
                    "sudah memiliki riwayat transaksi.",
                    400
                )

            cursor.execute("""
                DELETE FROM nasabah
                WHERE id = %s
            """, (id,))

            if cursor.rowcount == 0:
                return "Nasabah tidak ditemukan.", 404

        conn.commit()

        return redirect(
            url_for("data_nasabah")
        )

    finally:
        conn.close()


# ==========================================
# TRANSAKSI SETORAN
# ==========================================

@app.route(
    "/transaksi",
    methods=["GET", "POST"]
)
@admin_required
def transaksi_setoran():
    conn = get_db()

    try:
        with conn.cursor(
            cursor_factory=RealDictCursor
        ) as cursor:

            hari_ini = tanggal_sekarang()

            awal_minggu, akhir_minggu = (
                periode_mingguan(hari_ini)
            )

            if request.method == "POST":

                nasabah_id = request.form.get(
                    "nasabah_id", ""
                ).strip()

                tanggal = request.form.get(
                    "tanggal", ""
                ).strip()

                keterangan = request.form.get(
                    "keterangan", ""
                ).strip()

                try:
                    nasabah_id = int(nasabah_id)

                    if not tanggal:
                        raise ValueError(
                            "Tanggal wajib diisi."
                        )

                    tanggal_obj = date.fromisoformat(
                        tanggal
                    )

                    if not (
                        awal_minggu
                        <= tanggal_obj
                        <= akhir_minggu
                    ):
                        return (
                            "Tanggal setoran harus berada "
                            "pada minggu aktif "
                            f"({awal_minggu} sampai {akhir_minggu}).",
                            400
                        )

                    (
                        detail_sampah,
                        total_berat,
                        total_setoran
                    ) = ambil_detail_transaksi()

                except (
                    ValueError,
                    InvalidOperation,
                    TypeError
                ) as error:

                    return str(error), 400

                cursor.execute("""
                    SELECT id
                    FROM nasabah
                    WHERE id = %s
                """, (nasabah_id,))

                if cursor.fetchone() is None:
                    return "Nasabah tidak ditemukan.", 404

                cursor.execute("""
                    INSERT INTO transaksi_setoran (
                        nasabah_id,
                        tanggal,
                        total_berat,
                        total_setoran,
                        keterangan
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    RETURNING id
                """, (
                    nasabah_id,
                    tanggal_obj,
                    total_berat,
                    total_setoran,
                    keterangan
                ))

                transaksi_id = cursor.fetchone()["id"]

                for item in detail_sampah:

                    cursor.execute("""
                        INSERT INTO detail_transaksi_setoran (
                            transaksi_id,
                            jenis_sampah,
                            berat,
                            harga_per_kg,
                            subtotal
                        )
                        VALUES (%s, %s, %s, %s, %s)
                    """, (
                        transaksi_id,
                        item["jenis"],
                        item["berat"],
                        item["harga"],
                        item["subtotal"]
                    ))

                conn.commit()

                return redirect(
                    url_for("transaksi_setoran")
                )

            cursor.execute("""
                SELECT id, nama
                FROM nasabah
                ORDER BY nama ASC
            """)

            daftar_nasabah = cursor.fetchall()

            cursor.execute("""
                SELECT
                    t.id,
                    t.tanggal,
                    n.nama AS nama_nasabah,
                    t.total_berat,
                    t.total_setoran,
                    t.keterangan,

                    COALESCE(
                        STRING_AGG(
                            d.jenis_sampah || ' (' ||
                            d.berat::TEXT || ' kg)',
                            ', ' ORDER BY d.id
                        ),
                        '-'
                    ) AS rincian_sampah

                FROM transaksi_setoran t

                JOIN nasabah n
                    ON n.id = t.nasabah_id

                LEFT JOIN detail_transaksi_setoran d
                    ON d.transaksi_id = t.id

                WHERE t.tanggal >= %s
                  AND t.tanggal <= %s

                GROUP BY
                    t.id,
                    t.tanggal,
                    n.nama,
                    t.total_berat,
                    t.total_setoran,
                    t.keterangan

                ORDER BY t.tanggal DESC, t.id DESC
            """, (
                awal_minggu,
                akhir_minggu
            ))

            daftar_transaksi = cursor.fetchall()

        return render_template(
            "transaksi.html",
            daftar_nasabah=daftar_nasabah,
            daftar_transaksi=daftar_transaksi,
            awal_minggu=awal_minggu,
            akhir_minggu=akhir_minggu
        )

    finally:
        conn.close()


# ==========================================
# EDIT TRANSAKSI SETORAN
# ==========================================

@app.route(
    "/edit-transaksi/<int:id>",
    methods=["GET", "POST"]
)
@admin_required
def edit_transaksi(id):
    conn = get_db()

    try:
        with conn.cursor(
            cursor_factory=RealDictCursor
        ) as cursor:

            if request.method == "POST":

                nasabah_id = request.form.get(
                    "nasabah_id", ""
                ).strip()

                tanggal = request.form.get(
                    "tanggal", ""
                ).strip()

                keterangan = request.form.get(
                    "keterangan", ""
                ).strip()

                try:
                    nasabah_id = int(nasabah_id)

                    if not tanggal:
                        raise ValueError(
                            "Tanggal wajib diisi."
                        )

                    tanggal_obj = date.fromisoformat(
                        tanggal
                    )

                    (
                        detail_sampah,
                        total_berat,
                        total_setoran
                    ) = ambil_detail_transaksi()

                except (
                    ValueError,
                    InvalidOperation,
                    TypeError
                ) as error:

                    return str(error), 400

                cursor.execute("""
                    SELECT id
                    FROM transaksi_setoran
                    WHERE id = %s
                """, (id,))

                if cursor.fetchone() is None:
                    return "Transaksi tidak ditemukan.", 404

                cursor.execute("""
                    SELECT id
                    FROM nasabah
                    WHERE id = %s
                """, (nasabah_id,))

                if cursor.fetchone() is None:
                    return "Nasabah tidak ditemukan.", 404

                cursor.execute("""
                    UPDATE transaksi_setoran
                    SET nasabah_id = %s,
                        tanggal = %s,
                        total_berat = %s,
                        total_setoran = %s,
                        keterangan = %s
                    WHERE id = %s
                """, (
                    nasabah_id,
                    tanggal_obj,
                    total_berat,
                    total_setoran,
                    keterangan,
                    id
                ))

                cursor.execute("""
                    DELETE FROM detail_transaksi_setoran
                    WHERE transaksi_id = %s
                """, (id,))

                for item in detail_sampah:

                    cursor.execute("""
                        INSERT INTO detail_transaksi_setoran (
                            transaksi_id,
                            jenis_sampah,
                            berat,
                            harga_per_kg,
                            subtotal
                        )
                        VALUES (%s, %s, %s, %s, %s)
                    """, (
                        id,
                        item["jenis"],
                        item["berat"],
                        item["harga"],
                        item["subtotal"]
                    ))

                conn.commit()

                return redirect(
                    url_for("transaksi_setoran")
                )

            cursor.execute("""
                SELECT
                    id,
                    nasabah_id,
                    tanggal,
                    total_berat,
                    total_setoran,
                    keterangan
                FROM transaksi_setoran
                WHERE id = %s
            """, (id,))

            transaksi = cursor.fetchone()

            if transaksi is None:
                return "Transaksi tidak ditemukan.", 404

            cursor.execute("""
                SELECT id, nama
                FROM nasabah
                ORDER BY nama ASC
            """)

            daftar_nasabah = cursor.fetchall()

            cursor.execute("""
                SELECT
                    id,
                    jenis_sampah,
                    berat,
                    harga_per_kg,
                    subtotal
                FROM detail_transaksi_setoran
                WHERE transaksi_id = %s
                ORDER BY id ASC
            """, (id,))

            detail_sampah = cursor.fetchall()

        return render_template(
            "edit_transaksi.html",
            transaksi=transaksi,
            daftar_nasabah=daftar_nasabah,
            detail_sampah=detail_sampah
        )

    finally:
        conn.close()


# ==========================================
# HAPUS TRANSAKSI SETORAN
# ==========================================

@app.route(
    "/hapus-transaksi/<int:id>",
    methods=["POST"]
)
@admin_required
def hapus_transaksi(id):
    conn = get_db()

    try:
        with conn.cursor() as cursor:

            cursor.execute("""
                DELETE FROM transaksi_setoran
                WHERE id = %s
            """, (id,))

            if cursor.rowcount == 0:
                return "Transaksi tidak ditemukan.", 404

        conn.commit()

        halaman_kembali = request.form.get(
            "next", ""
        )

        if halaman_kembali.startswith("/arsip"):
            return redirect(halaman_kembali)

        return redirect(
            url_for("transaksi_setoran")
        )

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


# ==========================================
# BUKU TABUNGAN NASABAH
# ==========================================

@app.route("/buku-tabungan")
def buku_tabungan():
    conn = get_db()

    try:
        hari_ini = tanggal_sekarang()

        awal_bulan, awal_bulan_berikutnya = (
            periode_bulanan(hari_ini)
        )

        awal_tahun, awal_tahun_berikutnya = (
            periode_tahunan(hari_ini)
        )

        with conn.cursor(
            cursor_factory=RealDictCursor
        ) as cursor:

            cursor.execute("""
                SELECT
                    n.id,
                    n.nama,

                    COALESCE(r.jumlah_transaksi, 0)
                        AS jumlah_transaksi,

                    COALESCE(r.total_berat, 0)
                        AS total_berat,

                    COALESCE(r.saldo, 0)
                        AS saldo,

                    COALESCE(r.total_bulan, 0)
                        AS total_bulan,

                    COALESCE(r.total_tahun, 0)
                        AS total_tahun

                FROM nasabah n

                LEFT JOIN (
                    SELECT
                        nasabah_id,

                        COUNT(*) AS jumlah_transaksi,

                        COALESCE(
                            SUM(total_berat), 0
                        ) AS total_berat,

                        COALESCE(
                            SUM(total_setoran), 0
                        ) AS saldo,

                        COALESCE(
                            SUM(total_setoran) FILTER (
                                WHERE tanggal >= %s
                                  AND tanggal < %s
                            ), 0
                        ) AS total_bulan,

                        COALESCE(
                            SUM(total_setoran) FILTER (
                                WHERE tanggal >= %s
                                  AND tanggal < %s
                            ), 0
                        ) AS total_tahun

                    FROM transaksi_setoran
                    GROUP BY nasabah_id

                ) r ON r.nasabah_id = n.id

                ORDER BY n.nama ASC
            """, (
                awal_bulan,
                awal_bulan_berikutnya,
                awal_tahun,
                awal_tahun_berikutnya
            ))

            daftar_tabungan = cursor.fetchall()

            cursor.execute("""
                SELECT
                    (SELECT COUNT(*) FROM nasabah)
                        AS total_nasabah,

                    COALESCE(SUM(total_berat), 0)
                        AS total_berat,

                    COALESCE(SUM(total_setoran), 0)
                        AS total_saldo,

                    COALESCE(
                        SUM(total_setoran) FILTER (
                            WHERE tanggal >= %s
                              AND tanggal < %s
                        ), 0
                    ) AS total_bulan_ini,

                    COALESCE(
                        SUM(total_setoran) FILTER (
                            WHERE tanggal >= %s
                              AND tanggal < %s
                        ), 0
                    ) AS total_tahun_ini

                FROM transaksi_setoran
            """, (
                awal_bulan,
                awal_bulan_berikutnya,
                awal_tahun,
                awal_tahun_berikutnya
            ))

            statistik_tabungan = cursor.fetchone()

        return render_template(
            "buku_tabungan.html",
            daftar_tabungan=daftar_tabungan,
            total_nasabah=statistik_tabungan["total_nasabah"],
            total_berat=statistik_tabungan["total_berat"],
            total_saldo=statistik_tabungan["total_saldo"],
            total_bulan_ini=statistik_tabungan["total_bulan_ini"],
            total_tahun_ini=statistik_tabungan["total_tahun_ini"],
            bulan_aktif=nama_bulan(hari_ini.month),
            tahun_aktif=hari_ini.year
        )

    finally:
        conn.close()


# ==========================================
# DETAIL BUKU TABUNGAN
# ==========================================

@app.route("/detail-tabungan/<int:id>")
def detail_tabungan(id):
    conn = get_db()

    try:
        with conn.cursor(
            cursor_factory=RealDictCursor
        ) as cursor:

            cursor.execute("""
                SELECT
                    id,
                    nama,
                    alamat,
                    no_hp
                FROM nasabah
                WHERE id = %s
            """, (id,))

            nasabah = cursor.fetchone()

            if nasabah is None:
                return "Nasabah tidak ditemukan.", 404

            cursor.execute("""
                SELECT
                    t.id,
                    t.tanggal,
                    t.total_berat,
                    t.total_setoran,
                    t.keterangan,

                    COALESCE(
                        STRING_AGG(
                            d.jenis_sampah || ' (' ||
                            d.berat::TEXT || ' kg)',
                            ', ' ORDER BY d.id
                        ),
                        '-'
                    ) AS rincian_sampah

                FROM transaksi_setoran t

                LEFT JOIN detail_transaksi_setoran d
                    ON d.transaksi_id = t.id

                WHERE t.nasabah_id = %s

                GROUP BY
                    t.id,
                    t.tanggal,
                    t.total_berat,
                    t.total_setoran,
                    t.keterangan

                ORDER BY t.tanggal DESC, t.id DESC
            """, (id,))

            daftar_transaksi = cursor.fetchall()

        return render_template(
            "detail_tabungan.html",
            nasabah=nasabah,
            daftar_transaksi=daftar_transaksi
        )

    finally:
        conn.close()


# ==========================================
# ARSIP MINGGUAN, BULANAN, DAN TAHUNAN
# ==========================================

@app.route("/arsip")
def arsip():
    tahun_input = request.args.get(
        "tahun",
        type=int
    )

    bulan_input = request.args.get(
        "bulan",
        type=int
    )

    minggu_input = request.args.get(
        "minggu",
        type=str
    )

    hari_ini = tanggal_sekarang()

    if tahun_input is None:
        tahun_input = hari_ini.year

    if tahun_input < 1900 or tahun_input > 9998:
        tahun_input = hari_ini.year

    bulan_terpilih = (
        bulan_input
        if bulan_input
        else hari_ini.month
    )

    if not 1 <= bulan_terpilih <= 12:
        bulan_terpilih = hari_ini.month

    conn = get_db()

    try:
        with conn.cursor(
            cursor_factory=RealDictCursor
        ) as cursor:

            cursor.execute("""
                SELECT
                    EXTRACT(YEAR FROM tanggal)::INT AS tahun,
                    COUNT(*) AS jumlah_transaksi,
                    COALESCE(SUM(total_berat), 0) AS total_berat,
                    COALESCE(SUM(total_setoran), 0) AS total_setoran

                FROM transaksi_setoran

                GROUP BY EXTRACT(YEAR FROM tanggal)

                ORDER BY tahun DESC
            """)

            daftar_tahun = cursor.fetchall()

            cursor.execute("""
                SELECT
                    EXTRACT(MONTH FROM tanggal)::INT AS bulan,
                    COUNT(*) AS jumlah_transaksi,
                    COALESCE(SUM(total_berat), 0) AS total_berat,
                    COALESCE(SUM(total_setoran), 0) AS total_setoran

                FROM transaksi_setoran

                WHERE EXTRACT(YEAR FROM tanggal) = %s

                GROUP BY EXTRACT(MONTH FROM tanggal)

                ORDER BY bulan DESC
            """, (tahun_input,))

            daftar_bulan = cursor.fetchall()

            cursor.execute("""
                SELECT
                    DATE_TRUNC('week', tanggal)::DATE
                        AS awal_minggu,

                    (
                        DATE_TRUNC('week', tanggal)::DATE
                        + INTERVAL '6 days'
                    )::DATE AS akhir_minggu,

                    COUNT(*) AS jumlah_transaksi,

                    COALESCE(
                        SUM(total_berat), 0
                    ) AS total_berat,

                    COALESCE(
                        SUM(total_setoran), 0
                    ) AS total_setoran

                FROM transaksi_setoran

                WHERE EXTRACT(YEAR FROM tanggal) = %s
                  AND EXTRACT(MONTH FROM tanggal) = %s

                GROUP BY DATE_TRUNC('week', tanggal)

                ORDER BY awal_minggu DESC
            """, (
                tahun_input,
                bulan_terpilih
            ))

            daftar_minggu = cursor.fetchall()

            detail_minggu = []

            awal_minggu_terpilih = None
            akhir_minggu_terpilih = None

            if minggu_input:
                try:
                    awal_minggu_terpilih = (
                        date.fromisoformat(minggu_input)
                    )

                    akhir_minggu_terpilih = (
                        awal_minggu_terpilih
                        + timedelta(days=6)
                    )

                    cursor.execute("""
                        SELECT
                            t.id,
                            t.tanggal,
                            n.nama AS nama_nasabah,
                            t.total_berat,
                            t.total_setoran,
                            t.keterangan

                        FROM transaksi_setoran t

                        JOIN nasabah n
                            ON n.id = t.nasabah_id

                        WHERE t.tanggal >= %s
                          AND t.tanggal <= %s

                        ORDER BY t.tanggal DESC, t.id DESC
                    """, (
                        awal_minggu_terpilih,
                        akhir_minggu_terpilih
                    ))

                    detail_minggu = cursor.fetchall()

                except ValueError:
                    minggu_input = None
                    awal_minggu_terpilih = None
                    akhir_minggu_terpilih = None

        return render_template_string("""
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Arsip Data | WasteManage</title>

    <link rel="stylesheet"
          href="{{ url_for('static', filename='style.css') }}">

    <style>
        * { box-sizing: border-box; }

        body {
            margin: 0;
            font-family: Arial, sans-serif;
            background: #f4f8f5;
            color: #26382d;
        }

        .sidebar {
            position: fixed;
            top: 0;
            left: 0;
            width: 260px;
            height: 100vh;
            background: #174b35;
            color: white;
            padding: 25px 18px;
            overflow-y: auto;
            z-index: 100;
        }

        .sidebar-brand {
            font-size: 23px;
            font-weight: bold;
            margin-bottom: 5px;
        }

        .sidebar-subtitle {
            font-size: 12px;
            color: #c8dfd0;
            margin-bottom: 35px;
        }

        .sidebar-label {
            color: #b7d0c0;
            font-size: 11px;
            font-weight: bold;
            letter-spacing: 1px;
            margin: 20px 0 12px;
        }

        .sidebar a {
            display: flex;
            align-items: center;
            gap: 12px;
            text-decoration: none;
            color: #e1eee5;
            padding: 13px 14px;
            margin-bottom: 7px;
            border-radius: 9px;
            font-size: 14px;
            transition: .2s;
        }

        .sidebar a:hover,
        .sidebar a.active {
            background: #2d684b;
            color: white;
        }

        .archive-main {
            margin-left: 260px;
            padding: 30px;
            min-height: 100vh;
            width: calc(100% - 260px);
        }

        .page-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            flex-wrap: wrap;
            margin-bottom: 25px;
        }

        .page-header h1 {
            margin: 0 0 8px;
            font-size: 26px;
        }

        .muted {
            color: #718078;
            font-size: 13px;
        }

        .panel {
            background: white;
            border-radius: 13px;
            padding: 22px;
            margin-bottom: 20px;
            box-shadow: 0 4px 18px rgba(20,50,30,.05);
        }

        .panel h2 {
            margin: 0 0 17px;
            font-size: 18px;
        }

        .years,
        .months,
        .weeks {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
        }

        .item {
            display: block;
            text-decoration: none;
            color: #28513b;
            background: #edf5ef;
            border: 1px solid #dce9df;
            border-radius: 10px;
            padding: 13px 16px;
            min-width: 135px;
            transition: .2s;
        }

        .item:hover {
            border-color: #174b35;
            transform: translateY(-2px);
        }

        .item.active {
            background: #174b35;
            color: white;
            border-color: #174b35;
        }

        .item strong {
            display: block;
            margin-bottom: 7px;
        }

        .item small {
            display: block;
            font-size: 12px;
            margin-top: 3px;
            opacity: .85;
        }

        .table-wrap {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            min-width: 850px;
        }

        th, td {
            padding: 13px 12px;
            text-align: left;
            border-bottom: 1px solid #edf0ed;
            font-size: 13px;
        }

        th {
            color: #718078;
            font-weight: 600;
        }

        .empty {
            padding: 20px;
            color: #718078;
            background: #f7faf7;
            border-radius: 9px;
            width: 100%;
        }

        .back {
            display: inline-block;
            text-decoration: none;
            background: #174b35;
            color: white;
            padding: 11px 17px;
            border-radius: 9px;
            font-size: 13px;
        }

        .btn-edit {
            display: inline-block;
            padding: 8px 12px;
            background: #e8f1ff;
            color: #2457a6;
            text-decoration: none;
            border-radius: 7px;
            font-size: 12px;
            font-weight: bold;
        }

        .btn-delete {
            padding: 8px 12px;
            background: #feecec;
            color: #c62828;
            border: none;
            border-radius: 7px;
            font-size: 12px;
            font-weight: bold;
            cursor: pointer;
        }

        .action-group {
            display: flex;
            gap: 7px;
            align-items: center;
        }

        @media(max-width: 800px) {
            .sidebar { width: 210px; }

            .archive-main {
                margin-left: 210px;
                width: calc(100% - 210px);
                padding: 20px;
            }
        }

        @media(max-width: 600px) {
            .sidebar {
                position: relative;
                width: 100%;
                height: auto;
            }

            .archive-main {
                margin-left: 0;
                width: 100%;
                padding: 17px;
            }

            .page-header h1 {
                font-size: 22px;
            }
        }
    </style>
</head>

<body>

<aside class="sidebar">
    <div class="sidebar-brand">♻ WasteManage</div>
    <div class="sidebar-subtitle">Smart Management System</div>

    <div class="sidebar-label">MENU UTAMA</div>

    <a href="/">▦ Dashboard</a>

    {% if session.get("admin_id") %}
        <a href="/nasabah">♙ Data Nasabah</a>
        <a href="/transaksi">▤ Transaksi Setoran</a>
    {% endif %}

    <a href="/arsip" class="active">▣ Arsip Setoran</a>

    <a href="/buku-tabungan">▧ Buku Tabungan</a>

    <a href="/analisis">▥ Analisis Data</a>
    <a href="/chatbot">✧ Chatbot AI</a>
</aside>

<main class="archive-main">

    <div class="page-header">
        <div>
            <h1>Arsip Data Bank Sampah</h1>
            <div class="muted">
                Rekap transaksi berdasarkan minggu, bulan, dan tahun.
            </div>
        </div>

        <a class="back" href="/">Kembali ke Dashboard</a>
    </div>

    <section class="panel">
        <h2>Arsip Tahunan</h2>

        <div class="years">
            {% for item in daftar_tahun %}
            <a class="item {% if item.tahun == tahun_input %}active{% endif %}"
               href="{{ url_for('arsip', tahun=item.tahun) }}">

                <strong>{{ item.tahun }}</strong>

                <small>
                    {{ item.jumlah_transaksi }} transaksi
                </small>

                <small>
                    {{ "%.3f"|format(item.total_berat|float) }} kg
                </small>
            </a>
            {% else %}
            <div class="empty">
                Belum ada data arsip tahunan.
            </div>
            {% endfor %}
        </div>
    </section>

    <section class="panel">
        <h2>Arsip Bulanan — {{ tahun_input }}</h2>

        <div class="months">
            {% for item in daftar_bulan %}
            <a class="item {% if item.bulan == bulan_terpilih %}active{% endif %}"
               href="{{ url_for(
                   'arsip',
                   tahun=tahun_input,
                   bulan=item.bulan
               ) }}">

                <strong>
                    {{ [
                    '', 'Januari', 'Februari', 'Maret', 'April',
                    'Mei', 'Juni', 'Juli', 'Agustus',
                    'September', 'Oktober', 'November', 'Desember'
                    ][item.bulan] }}
                </strong>

                <small>
                    {{ item.jumlah_transaksi }} transaksi
                </small>

                <small>
                    {{ "%.3f"|format(item.total_berat|float) }} kg
                </small>
            </a>
            {% else %}
            <div class="empty">
                Belum ada transaksi pada tahun ini.
            </div>
            {% endfor %}
        </div>
    </section>

    <section class="panel">
        <h2>Arsip Mingguan</h2>

        <div class="weeks">
            {% for item in daftar_minggu %}
            <a class="item {% if minggu_input == item.awal_minggu|string %}active{% endif %}"
               href="{{ url_for(
                   'arsip',
                   tahun=tahun_input,
                   bulan=bulan_terpilih,
                   minggu=item.awal_minggu
               ) }}">

                <strong>
                    {{ item.awal_minggu.strftime('%d %b') }}
                    – {{ item.akhir_minggu.strftime('%d %b %Y') }}
                </strong>

                <small>
                    {{ item.jumlah_transaksi }} transaksi
                </small>

                <small>
                    {{ "%.3f"|format(item.total_berat|float) }} kg
                </small>
            </a>
            {% else %}
            <div class="empty">
                Belum ada transaksi pada bulan ini.
            </div>
            {% endfor %}
        </div>
    </section>

    {% if minggu_input and awal_minggu_terpilih %}
    <section class="panel">

        <h2>Detail Transaksi Minggu Terpilih</h2>

        <div class="muted" style="margin-bottom:17px;">
            Periode
            {{ awal_minggu_terpilih.strftime('%d-%m-%Y') }}
            sampai
            {{ akhir_minggu_terpilih.strftime('%d-%m-%Y') }}
        </div>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Tanggal</th>
                        <th>Nama Nasabah</th>
                        <th>Total Berat</th>
                        <th>Total Setoran</th>
                        <th>Keterangan</th>
                        {% if session.get("admin_id") %}<th>Aksi</th>{% endif %}
                    </tr>
                </thead>

                <tbody>
                    {% for item in detail_minggu %}
                    <tr>
                        <td>{{ item.tanggal }}</td>
                        <td>{{ item.nama_nasabah }}</td>
                        <td>{{ item.total_berat }} kg</td>

                        <td>
                            Rp {{ "{:,.0f}".format(item.total_setoran|float) }}
                        </td>

                        <td>{{ item.keterangan or '-' }}</td>

                        {% if session.get("admin_id") %}
                        <td>
                            <div class="action-group">

                                <a class="btn-edit"
                                   href="{{ url_for(
                                       'edit_transaksi',
                                       id=item.id
                                   ) }}">
                                    Edit
                                </a>

                                <form method="POST"
                                      action="{{ url_for(
                                          'hapus_transaksi',
                                          id=item.id
                                      ) }}"
                                      onsubmit="return confirm('Yakin ingin menghapus transaksi ini?');"
                                      style="margin:0;">

                                    <input type="hidden"
                                           name="next"
                                           value="{{ request.full_path }}">

                                    <button type="submit"
                                            class="btn-delete">
                                        Hapus
                                    </button>
                                </form>

                            </div>
                        </td>
                        {% endif %}
                    </tr>

                    {% else %}
                    <tr>
                        <td colspan="{% if session.get("admin_id") %}6{% else %}5{% endif %}">
                            Tidak ada transaksi pada minggu ini.
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
    </section>
    {% endif %}

</main>
</body>
</html>
        """,
            daftar_tahun=daftar_tahun,
            daftar_bulan=daftar_bulan,
            daftar_minggu=daftar_minggu,
            detail_minggu=detail_minggu,
            tahun_input=tahun_input,
            bulan_terpilih=bulan_terpilih,
            minggu_input=minggu_input,
            awal_minggu_terpilih=awal_minggu_terpilih,
            akhir_minggu_terpilih=akhir_minggu_terpilih
        )

    finally:
        conn.close()


# ==========================================
# CHATBOT
# ==========================================

@app.route("/chatbot")
def chatbot():
    return render_template("chatbot.html")


# ==========================================
# ANALISIS DATA
# ==========================================

@app.route("/analisis")
def analisis():
    hari_ini = tanggal_sekarang()

    periode = request.args.get(
        "periode",
        "mingguan"
    )

    tahun = request.args.get(
        "tahun",
        type=int
    ) or hari_ini.year

    bulan = request.args.get(
        "bulan",
        type=int
    ) or hari_ini.month

    if periode not in (
        "mingguan",
        "bulanan",
        "tahunan"
    ):
        periode = "mingguan"

    if not 1 <= bulan <= 12:
        bulan = hari_ini.month

    if tahun < 1900 or tahun > 9998:
        tahun = hari_ini.year

    if periode == "mingguan":

        awal_periode, akhir_minggu = (
            periode_mingguan(hari_ini)
        )

        akhir_periode = (
            akhir_minggu + timedelta(days=1)
        )

        label_periode = (
            f"Minggu {awal_periode.strftime('%d-%m-%Y')} "
            f"sampai {akhir_minggu.strftime('%d-%m-%Y')}"
        )

    elif periode == "bulanan":

        tanggal_acuan = date(tahun, bulan, 1)

        awal_periode, akhir_periode = (
            periode_bulanan(tanggal_acuan)
        )

        label_periode = (
            f"{nama_bulan(bulan)} {tahun}"
        )

    else:

        awal_periode, akhir_periode = (
            periode_tahunan(
                date(tahun, 1, 1)
            )
        )

        label_periode = f"Tahun {tahun}"

    conn = get_db()

    try:
        with conn.cursor(
            cursor_factory=RealDictCursor
        ) as cursor:

            cursor.execute("""
                SELECT
                    d.jenis_sampah AS jenis,
                    COUNT(*) AS jumlah_data,
                    COALESCE(SUM(d.berat), 0) AS total_berat

                FROM detail_transaksi_setoran d

                JOIN transaksi_setoran t
                    ON t.id = d.transaksi_id

                WHERE t.tanggal >= %s
                  AND t.tanggal < %s

                GROUP BY d.jenis_sampah

                ORDER BY d.jenis_sampah ASC
            """, (
                awal_periode,
                akhir_periode
            ))

            hasil = cursor.fetchall()

            cursor.execute("""
                SELECT
                    COUNT(d.id) AS total_data,

                    COALESCE(
                        SUM(d.berat), 0
                    ) AS total_berat,

                    COUNT(DISTINCT t.id)
                        AS total_transaksi,

                    COALESCE(
                        SUM(d.subtotal), 0
                    ) AS total_setoran

                FROM transaksi_setoran t

                LEFT JOIN detail_transaksi_setoran d
                    ON d.transaksi_id = t.id

                WHERE t.tanggal >= %s
                  AND t.tanggal < %s
            """, (
                awal_periode,
                akhir_periode
            ))

            ringkasan = cursor.fetchone()

            grafik_bulanan = []

            if periode == "tahunan":

                cursor.execute("""
                    SELECT
                        EXTRACT(MONTH FROM t.tanggal)::INT
                            AS bulan,

                        COALESCE(
                            SUM(d.berat), 0
                        ) AS total_berat

                    FROM transaksi_setoran t

                    JOIN detail_transaksi_setoran d
                        ON d.transaksi_id = t.id

                    WHERE t.tanggal >= %s
                      AND t.tanggal < %s

                    GROUP BY EXTRACT(MONTH FROM t.tanggal)

                    ORDER BY bulan ASC
                """, (
                    awal_periode,
                    akhir_periode
                ))

                grafik_bulanan = cursor.fetchall()

            grafik_mingguan = []

            if periode == "mingguan":

                cursor.execute("""
                    SELECT
                        t.tanggal,

                        COALESCE(
                            SUM(d.berat), 0
                        ) AS total_berat

                    FROM transaksi_setoran t

                    JOIN detail_transaksi_setoran d
                        ON d.transaksi_id = t.id

                    WHERE t.tanggal >= %s
                      AND t.tanggal < %s

                    GROUP BY t.tanggal

                    ORDER BY t.tanggal ASC
                """, (
                    awal_periode,
                    akhir_periode
                ))

                grafik_mingguan = cursor.fetchall()

        return render_template(
            "analisis.html",
            hasil=hasil,
            ringkasan=ringkasan,
            periode=periode,
            tahun=tahun,
            bulan=bulan,
            label_periode=label_periode,
            grafik_bulanan=grafik_bulanan,
            grafik_mingguan=grafik_mingguan
        )

    finally:
        conn.close()


# ==========================================
# API CHATBOT GEMINI
# STREAMING RESPONS
# ==========================================

@app.route("/api/chat", methods=["POST"])
def api_chat():

    data = request.get_json(silent=True) or {}

    message = data.get("message", "")

    if not isinstance(message, str):
        return jsonify({
            "error": "Format pertanyaan tidak valid."
        }), 400

    message = message.strip()

    if not message:
        return jsonify({
            "error": "Silakan masukkan pertanyaan."
        }), 400

    if len(message) > 2000:
        return jsonify({
            "error": "Pertanyaan terlalu panjang. Silakan ringkas pertanyaan Anda."
        }), 400

    try:
        client = get_gemini_client()

    except Exception as error:
        print(
            "Error Gemini:",
            repr(error)
        )

        return jsonify({
            "error": "Layanan AI belum tersedia. Periksa GEMINI_API_KEY pada file .env."
        }), 500

    prompt = f"""
Kamu adalah asisten AI Smart Waste Management.

Tugas utama kamu membantu pengguna memahami:

- Sampah organik, anorganik, dan B3.
- Cara memilah sampah dengan benar.
- Pengolahan sampah rumah tangga.
- Daur ulang sampah.
- Pembuatan pupuk kompos.
- Pengurangan sampah.
- Pengelolaan lingkungan.

ATURAN JAWABAN:

1. Gunakan bahasa Indonesia yang sederhana, ramah, dan jelas.
2. Langsung jawab inti pertanyaan tanpa salam pembuka.
3. Berikan penjelasan yang cukup dan mudah dipahami.
4. Jangan memberikan jawaban terlalu pendek.
5. Jangan mengulang pertanyaan pengguna.
6. Gunakan daftar bernomor jika menjelaskan beberapa poin.
7. Sertakan contoh nyata jika diperlukan.
8. Untuk pertanyaan sederhana, jawab sekitar 2-4 paragraf pendek.
9. Untuk pertanyaan cara melakukan sesuatu, berikan langkah berurutan.
10. Hindari pengulangan kalimat.
11. Untuk sampah B3, berikan peringatan keselamatan.
12. Jangan mengarang data transaksi atau data nasabah.
13. Jika pertanyaan di luar topik, arahkan kembali dengan sopan.
14. Pastikan jawaban selesai dan tidak menggantung.

CONTOH GAYA JAWABAN:

Pertanyaan: Apa manfaat membuat kompos?

Jawaban:

Membuat kompos memiliki beberapa manfaat:

1. Mengurangi sampah organik yang dibuang ke tempat pembuangan akhir.
2. Menghasilkan pupuk alami untuk menyuburkan tanaman.
3. Memperbaiki struktur dan kesuburan tanah.
4. Mengurangi ketergantungan pada pupuk kimia.

Kompos dapat dibuat dari sisa sayuran, kulit buah,
dan daun kering.

PERTANYAAN PENGGUNA:
{message}
"""

    def generate():

        try:
            stream = client.models.generate_content_stream(
                model="gemini-flash-latest",
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=0.3,
                    max_output_tokens=1200
                )
            )

            for chunk in stream:

                teks = getattr(
                    chunk,
                    "text",
                    None
                )

                if teks:

                    payload = json.dumps(
                        {"text": teks},
                        ensure_ascii=False
                    )

                    yield f"data: {payload}\n\n"

            yield "data: [DONE]\n\n"

        except Exception as error:

            print(
                "Error Streaming Gemini:",
                repr(error)
            )

            payload = json.dumps({
                "error": (
                    "Maaf, chatbot sedang mengalami kendala. "
                    "Silakan coba kembali."
                )
            }, ensure_ascii=False)

            yield f"data: {payload}\n\n"

            yield "data: [DONE]\n\n"

    return Response(
        stream_with_context(generate()),
        content_type="text/event-stream; charset=utf-8",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive"
        }
    )


# ==========================================
# MENJALANKAN APLIKASI
# ==========================================

if __name__ == "__main__":

    init_db()

    app.run(
        debug=True,
        threaded=True
    )
