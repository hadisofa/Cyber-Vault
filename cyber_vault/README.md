# CYBER VAULT

**Aplikasi Pengamanan File Menggunakan ECB, CBC, dan CTR**

Cyber Vault adalah aplikasi edukasi berbasis Streamlit yang mengikuti
Pertemuan 9 – Sandi Blok (Block Cipher). Pengguna memilih mode ECB, CBC, atau CTR,
memasukkan kunci 4-bit, dan mengenkripsi file 4-bit per nibble.

Metode ini sengaja dibuat sederhana sesuai materi. Ini bukan AES dan tidak
memiliki tag autentikasi. Jangan gunakan aplikasi ini untuk melindungi
data sensitif di dunia nyata.

## Fitur

- Enkripsi dan dekripsi file melalui Streamlit.
- Mode ECB, CBC, dan CTR.
- Kunci biner tepat 4-bit, misalnya `1011`.
- Operasi XOR dan rotasi kiri sesuai contoh materi.
- File `.enc` berisi metadata dan teks tersandi.
- Nama file asli disimpan pada payload terenkripsi.
- Dasbor, riwayat lokal, dan halaman penjelasan materi.
- UI lokal bernuansa olive, sage, dan krem.

## Cara kerja

Setiap byte file dipecah menjadi dua blok 4-bit. Untuk kunci `K`:

- ECB: `C = rotate_left((P XOR K), 1)`
- CBC: `C1 = E(P1 XOR 0000)` dan `Ci = E(Pi XOR C(i-1))`
- CTR: `Ci = Pi XOR E(counter_i)` dengan pencacah mulai dari `0001`

ECB mendekripsi setiap blok dengan rotasi kanan lalu XOR kunci. CBC
mengembalikan blok dengan rotasi kanan, XOR kunci, lalu XOR ciphertext
sebelumnya. Pencacah CTR hanya 4-bit, sehingga nilainya berulang setiap
16 nibble dan aliran kuncinya juga berulang.

## Struktur proyek

```text
cyber_vault/
├── app.py
├── .gitignore
├── requirements.txt
├── README.md
├── PANDUAN_PROYEK.md
├── Panduan_Belajar_Cyber_Vault.docx
├── .streamlit/
├── assets/
├── data/
├── modules/
│   ├── block_cipher.py
│   ├── crypto_utils.py
│   ├── decryption.py
│   ├── encryption.py
│   └── history.py
└── tests/
    └── test_vault.py
```

## Menjalankan

```powershell
cd "D:\PROJEK KEAMANAN SIBER\cyber_vault"
.\.venv\Scripts\Activate.ps1
python -m streamlit run app.py
```

## Deploy ke Streamlit Community Cloud

1. Pasang Git jika belum tersedia, lalu buat repositori GitHub publik yang
   kosong. Dari PowerShell, jalankan perintah berikut di folder proyek
   (ganti nama akun dan repositori):

   ```powershell
   git init
   git add .
   git commit -m "Initial Cyber Vault app"
   git branch -M main
   git remote add origin https://github.com/NAMA-USER/NAMA-REPO.git
   git push -u origin main
   ```

   `.gitignore` mengecualikan lingkungan virtual, secrets, dan riwayat lokal.
   Pastikan `app.py` berada di root repositori.
2. Buka [Streamlit Community Cloud](https://share.streamlit.io/), pilih **New
   app**, lalu hubungkan repositori, branch `main`, dan file `app.py`.
3. Pilih **Deploy**. Aplikasi akan mendapat URL publik.

Riwayat aktivitas di hosting menggunakan penyimpanan lokal sementara dan bisa
hilang saat aplikasi dimulai ulang. Aplikasi publik dapat diakses orang lain;
jangan unggah file sensitif karena algoritma ini hanya simulasi edukasi.

## Demonstrasi

1. Pilih **Enkripsi File**.
2. Unggah file dan pilih mode ECB, CBC, atau CTR.
3. Masukkan kunci tepat 4-bit, misalnya `1011`.
4. Unduh file `.enc`.
5. Pilih **Dekripsi File**, unggah file `.enc`, lalu masukkan kunci yang sama.
6. Mode operasi dibaca dari metadata file `.enc`; pengguna tidak perlu memilih
   mode lagi saat dekripsi.

Contoh ECB dari materi:

```text
Teks asli:     1010 0010 0011 1010 1001
Kunci:         1011
Teks tersandi: 0010 0011 0001 0010 0100
```

## Pengujian

```powershell
python -m unittest discover -s tests -v
```

Pengujian mencakup contoh ECB, CBC, dan CTR dari materi, round trip setiap
mode, file kosong, validasi kunci 4-bit, container rusak, dan riwayat lokal.
