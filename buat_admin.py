
import os
import getpass
import psycopg2

from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    print("DATABASE_URL tidak ditemukan di file .env")
    raise SystemExit

username = "adminbankSampah"
email = "aryay6343@gmail.com"

password = getpass.getpass("Buat password Admin: ")
konfirmasi = getpass.getpass("Ulangi password: ")

if len(password) < 8:
    print("Password minimal 8 karakter.")
    raise SystemExit

if password != konfirmasi:
    print("Password tidak sama.")
    raise SystemExit

password_hash = generate_password_hash(password)

try:
    conn = psycopg2.connect(DATABASE_URL)
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM admin_users")
    jumlah = cur.fetchone()[0]

    if jumlah > 0:
        print("Akun Admin sudah tersedia. Tidak ada perubahan.")
    else:
        cur.execute("""
            INSERT INTO admin_users
            (id, username, email, password_hash)
            VALUES (1, %s, %s, %s)
        """, (username, email, password_hash))

        conn.commit()
        print("Akun Admin berhasil dibuat!")
        print("Username:", username)
        print("Email:", email)

    cur.close()
    conn.close()

except Exception as e:
    print("Gagal membuat akun Admin:", e)

