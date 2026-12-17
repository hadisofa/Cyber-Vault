import base64
from pathlib import Path

import streamlit as st

from modules.crypto_utils import InvalidEncryptedFileError, safe_filename
from modules.decryption import decrypt_file
from modules.encryption import encrypt_file
from modules.history import (
    HistoryStoreError,
    clear_history,
    get_history,
    record_activity,
)
from modules.text_codec import (
    MAX_TEXT_OUTPUT_BYTES,
    ciphertext_to_blocks,
    container_to_base64,
    container_to_hex,
    text_to_container,
)


BASE_DIRECTORY = Path(__file__).resolve().parent
ASSETS_DIRECTORY = BASE_DIRECTORY / "assets"
PAGE_NAMES = [
    "Dashboard",
    "File Encryption",
    "File Decryption",
    "Activity History",
    "About Block Cipher",
]
PAGE_LABELS = {
    "Dashboard": "Dasbor",
    "File Encryption": "Enkripsi File",
    "File Decryption": "Dekripsi File",
    "Activity History": "Riwayat Aktivitas",
    "About Block Cipher": "Tentang Sandi Blok",
}
PAGE_ICONS = {
    "Dashboard": "⌂",
    "File Encryption": "↗",
    "File Decryption": "↙",
    "Activity History": "◷",
    "About Block Cipher": "ⓘ",
}


def _record_activity(filename: str, action: str, status: str) -> None:
    try:
        record_activity(filename, action, status)
    except HistoryStoreError as error:
        st.session_state.history_error = str(error)


def _clear_encrypt_key() -> None:
    st.session_state.encrypt_key = ""

def _clear_decrypt_key() -> None:
    st.session_state.decrypt_key = ""


TEXT_SOURCE_FILENAME = "pesan.txt"


def handle_encryption() -> None:
    """Validate form values and encrypt the selected file or typed text."""
    st.session_state.encrypted_download = b""
    st.session_state.encrypted_download_name = ""
    st.session_state.encryption_error = ""
    source = st.session_state.get("encrypt_source", "File")
    key = st.session_state.get("encrypt_key", "")
    mode = st.session_state.get("encrypt_mode") or "ECB"

    if source == "Teks":
        typed_text = st.session_state.get("encrypt_text", "")
        has_input = bool(typed_text)
        original_name = TEXT_SOURCE_FILENAME
        filename = TEXT_SOURCE_FILENAME
        data = typed_text.encode("utf-8")
        missing_message = "Ketik teks yang akan dienkripsi."
    else:
        uploaded_file = st.session_state.get("encrypt_upload")
        has_input = uploaded_file is not None
        original_name = uploaded_file.name if has_input else ""
        filename = safe_filename(original_name) if has_input else "—"
        data = uploaded_file.getvalue() if has_input else b""
        missing_message = "Pilih file yang akan dienkripsi."

    try:
        if not has_input:
            st.session_state.encryption_error = missing_message
            return

        encrypted_data, selected_mode = encrypt_file(
            data,
            original_name,
            key,
            mode,
        )
        st.session_state.encrypted_download = encrypted_data
        st.session_state.encrypted_download_name = filename + "-" + selected_mode + ".enc"
        _record_activity(filename, "Enkripsi", "Berhasil")
    except (ValueError, TypeError) as error:
        st.session_state.encryption_error = str(error)
        if has_input:
            _record_activity(filename, "Enkripsi", "Gagal")
    finally:
        _clear_encrypt_key()


def handle_decryption() -> None:
    """Decrypt an uploaded .enc file or pasted Base64/hex text with the entered key."""
    st.session_state.decrypted_download = b""
    st.session_state.decrypted_download_name = ""
    st.session_state.decryption_error = ""
    source = st.session_state.get("decrypt_source", "File .enc")
    key = st.session_state.get("decrypt_key", "")

    uploaded_file = None
    pasted_text = ""
    if source == "Teks":
        pasted_text = st.session_state.get("decrypt_text", "")
        has_input = bool(pasted_text.strip())
        filename = "teks"
        missing_message = "Tempel teks terenkripsi (Base64 atau hex) yang akan didekripsi."
    else:
        uploaded_file = st.session_state.get("decrypt_upload")
        has_input = uploaded_file is not None
        filename = safe_filename(uploaded_file.name) if has_input else "—"
        missing_message = "Pilih file .enc yang akan didekripsi."

    try:
        if not has_input:
            st.session_state.decryption_error = missing_message
            return

        if source == "Teks":
            container = text_to_container(pasted_text)
        else:
            container = uploaded_file.getvalue()

        plaintext, original_filename = decrypt_file(container, key)
        st.session_state.decrypted_download = plaintext
        st.session_state.decrypted_download_name = original_filename
        _record_activity(original_filename, "Dekripsi", "Berhasil")
    except InvalidEncryptedFileError as error:
        st.session_state.decryption_error = (
            f"Kunci atau mode tidak sesuai. {error}"
        )
        if has_input:
            _record_activity(filename, "Dekripsi", "Gagal")
    except ValueError as error:
        st.session_state.decryption_error = str(error)
        if has_input:
            _record_activity(filename, "Dekripsi", "Gagal")
    finally:
        _clear_decrypt_key()


def navigate_to(page_name: str) -> None:
    st.session_state.current_page = page_name


def format_size(size_in_bytes: int) -> str:
    size = float(size_in_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} GB"


def render_text_outputs(container: bytes) -> None:
    """Show the encrypted container as copyable text next to the download."""
    if len(container) > MAX_TEXT_OUTPUT_BYTES:
        st.info("Hasil terlalu besar untuk ditampilkan sebagai teks. Gunakan tombol unduh.")
        return
    st.markdown("**Hasil dalam bentuk teks**")
    base64_tab, hex_tab, blocks_tab = st.tabs(["Base64", "Hex", "Blok 4-bit"])
    with base64_tab:
        st.caption(
            "Salin teks ini. Untuk membukanya lagi, tempel di halaman Dekripsi File "
            "(pilih Teks)."
        )
        st.code(container_to_base64(container), language=None, wrap_lines=True)
    with hex_tab:
        st.caption(
            "Isinya sama dengan Base64, hanya ditulis dalam heksadesimal. "
            "Bisa ditempel di halaman Dekripsi File (pilih Teks)."
        )
        st.code(container_to_hex(container), language=None, wrap_lines=True)
    with blocks_tab:
        st.caption(
            "Hanya isi tersandi, untuk dibaca atau dilaporkan. Tidak bisa didekripsi "
            "dari sini karena tanpa header; gunakan Base64, hex, atau file .enc."
        )
        st.code(ciphertext_to_blocks(container), language=None, wrap_lines=True)


def render_plaintext_preview(data: bytes) -> None:
    """Show decrypted content on screen when it is text."""
    if not data:
        st.caption("Isi hasil dekripsi kosong.")
        return
    if len(data) > MAX_TEXT_OUTPUT_BYTES:
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        st.caption("Isinya bukan teks, jadi hanya tersedia lewat tombol unduh.")
        return
    st.markdown("**Isi hasil dekripsi**")
    st.code(text, language=None, wrap_lines=True)


st.set_page_config(
    page_title="Cyber Vault | ECB-CBC-CTR",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

css = (ASSETS_DIRECTORY / "style.css").read_text(encoding="utf-8")
st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)
logo_svg = base64.b64encode((ASSETS_DIRECTORY / "logo.svg").read_bytes()).decode("ascii")

for state_key, initial_value in (
    ("current_page", "Dashboard"),
    ("encrypted_download", b""),
    ("encrypted_download_name", ""),
    ("encryption_error", ""),
    ("decrypted_download", b""),
    ("decrypted_download_name", ""),
    ("decryption_error", ""),
    ("history_error", ""),
):
    st.session_state.setdefault(state_key, initial_value)

with st.sidebar:
    st.markdown(
        f"""
        <div class="brand">
            <img src="data:image/svg+xml;base64,{logo_svg}" alt="Logo Cyber Vault">
            <div><span>CYBER</span><strong>VAULT</strong></div>
        </div>
        <div class="sidebar-caption">KEAMANAN FILE PRIBADI</div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown("---")
    st.markdown('<div class="nav-label">RUANG KERJA</div>', unsafe_allow_html=True)
    selected_page = st.radio(
        "Navigasi",
        PAGE_NAMES,
        key="current_page",
        format_func=lambda page: f"{PAGE_ICONS[page]}   {PAGE_LABELS[page]}",
        label_visibility="collapsed",
    )
    st.markdown("---")
    st.markdown(
        """
        <div class="sidebar-security">
            <div class="status-dot"></div>
            <div><b>BRANKAS LOKAL</b><br><span>Kunci tidak disimpan di riwayat</span></div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.caption("ECB · CBC · CTR · 4-BIT")

try:
    activity_records = get_history()
except HistoryStoreError as error:
    activity_records = []
    st.session_state.history_error = str(error)

if st.session_state.history_error:
    st.error(f"Masalah penyimpanan riwayat: {st.session_state.history_error}")
    st.session_state.history_error = ""

page_title_col, page_badge_col = st.columns([5, 1])
with page_title_col:
    st.markdown(
        f"""
        <div class="page-heading">
            <div class="eyebrow">CYBER VAULT / RUANG KERJA AMAN</div>
            <h1>{PAGE_LABELS[selected_page]}</h1>
        </div>
        """,
        unsafe_allow_html=True,
    )
with page_badge_col:
    st.markdown(
        '<div class="secure-badge"><span>●</span> ECB / CBC / CTR</div>',
        unsafe_allow_html=True,
    )

if selected_page == "Dashboard":
    successful_encryptions = sum(
        record.get("aktivitas") == "Enkripsi" and record.get("status") == "Berhasil"
        for record in activity_records
    )
    successful_decryptions = sum(
        record.get("aktivitas") == "Dekripsi" and record.get("status") == "Berhasil"
        for record in activity_records
    )
    successful_operations = successful_encryptions + successful_decryptions
    recent_records = activity_records[:5]

    st.markdown(
        """
        <section class="hero">
            <div class="hero-copy">
                <div class="eyebrow cyan">BRANKAS FILE PRIBADIMU</div>
                <h2>Amankan file.<br><span>Kendalikan aksesnya.</span></h2>
                <p>Enkripsi file secara lokal dengan metode sandi blok dari materi:
                ECB, CBC, atau CTR menggunakan kunci 4-bit dan blok 4-bit.</p>
            </div>
            <div class="hero-mark"><div class="hero-ring">CV</div><small>BRANKAS<br>TERLINDUNGI</small></div>
        </section>
        """,
        unsafe_allow_html=True,
    )

    stat_one, stat_two, stat_three = st.columns(3)
    stat_one.metric("File dienkripsi", successful_encryptions, help="Enkripsi berhasil di perangkat ini.")
    stat_two.metric("File didekripsi", successful_decryptions, help="Dekripsi berhasil.")
    stat_three.metric("Aktivitas berhasil", successful_operations)

    encrypt_card, decrypt_card = st.columns(2, gap="large")
    with encrypt_card:
        st.markdown(
            """
            <div class="action-card">
                <div class="card-icon">↗</div>                <div class="eyebrow">LINDUNGI FILE</div>
                <h3>Enkripsi File</h3>
                <p>Kunci file atau teks dengan kunci pilihanmu.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.button(
            "Mulai enkripsi  →",
            key="go_encrypt",
            on_click=navigate_to,
            args=("File Encryption",),
            width="stretch",
        )
    with decrypt_card:
        st.markdown(
            """
            <div class="action-card">
                <div class="card-icon">↙</div>                <div class="eyebrow">PULIHKAN FILE</div>
                <h3>Dekripsi File</h3>
                <p>Pulihkan file atau teks dengan kunci yang tepat.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.button(
            "Mulai dekripsi  →",
            key="go_decrypt",
            on_click=navigate_to,
            args=("File Decryption",),
            width="stretch",
        )

    st.markdown("### Aktivitas terbaru")
    if recent_records:
        st.dataframe(
            [
                {
                    "Waktu": record.get("waktu", "—"),
                    "File": record.get("nama_file", "—"),
                    "Aktivitas": record.get("aktivitas", "—"),
                    "Status": record.get("status", "—"),
                }
                for record in recent_records
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.info("Belum ada aktivitas. Mulai dengan mengenkripsi file pertama.")

elif selected_page == "File Encryption":
    st.markdown(
        '<p class="page-intro">Pilih file atau ketik teks, isi kunci (teks bebas), dan pilih mode '
        'operasi. Hasilnya berupa file <code>.enc</code> atau teks Base64/hex yang dapat dibuka '
        'kembali dengan kunci yang sama.</p>',
        unsafe_allow_html=True,
    )
    upload_column, info_column = st.columns([1.25, 1], gap="large")
    with upload_column:
        st.radio(
            "Yang diamankan",
            ["File", "Teks"],
            key="encrypt_source",
            horizontal=True,
        )
        with st.form("encryption_form"):
            if st.session_state.encrypt_source == "Teks":
                st.text_area(
                    "Ketik teks yang akan diamankan",
                    key="encrypt_text",
                    height=140,
                    placeholder="Tulis pesan, catatan, atau teks apa pun di sini",
                )
            else:
                uploaded_file = st.file_uploader(
                    "Pilih file untuk diamankan",
                    key="encrypt_upload",
                    help="Semua tipe file didukung. File diproses sebagai data biner.",
                )
                if uploaded_file is not None:
                    file_name, file_size = st.columns([2, 1])
                    file_name.metric("Nama file", safe_filename(uploaded_file.name))
                    file_size.metric("Ukuran", format_size(uploaded_file.size))
            mode = st.segmented_control(
                "Mode operasi",
                ["ECB", "CBC", "CTR"],
                key="encrypt_mode",
                default="ECB",
            )
            st.text_input(
                "Kunci / password",
                key="encrypt_key",
                type="password",
                placeholder="Masukkan kunci atau password",
                help=(
                    "Boleh berisi huruf, angka, atau simbol apa pun. "
                    "Teks diubah menjadi kunci 4-bit secara otomatis."
                ),
            )
            st.form_submit_button(
                "🔐  Enkripsi File",
                type="primary",
                width="stretch",
                on_click=handle_encryption,
            )
    with info_column:
        st.markdown(
            """
            <div class="info-panel">
                <div class="eyebrow cyan">ALUR ENKRIPSI</div>
                <h3>Proses pengamanan file</h3>
                <ol>
                    <li>Teks asli dibagi menjadi blok-blok 4-bit.</li>
                    <li>ECB mengenkripsi setiap blok secara terpisah.</li>
                    <li>CBC meng-XOR setiap blok dengan teks tersandi sebelumnya.</li>
                    <li>CTR mengenkripsi pencacah lalu meng-XOR hasilnya dengan teks asli.</li>
                </ol>
            </div>
            """,
            unsafe_allow_html=True,
        )

    if st.session_state.encryption_error:
        st.error(st.session_state.encryption_error)
    if st.session_state.encrypted_download:
        st.success("Enkripsi berhasil. File terenkripsi siap diunduh.")
        st.download_button(
            "⬇  Unduh file terenkripsi",
            data=st.session_state.encrypted_download,
            file_name=st.session_state.encrypted_download_name,
            mime="application/octet-stream",
            type="primary",
            width="stretch",
        )
        render_text_outputs(st.session_state.encrypted_download)
        st.caption(
            f"Ukuran file terenkripsi: {format_size(len(st.session_state.encrypted_download))}. "
            "Simpan kunci beserta mode operasi."
        )

elif selected_page == "File Decryption":
    st.markdown(
        '<p class="page-intro">Pilih file Cyber Vault berekstensi <code>.enc</code> atau tempel '
        'teks Base64/hex hasil enkripsi. Masukkan kunci yang digunakan saat enkripsi. '
        'Mode dibaca dari metadata.</p>',
        unsafe_allow_html=True,
    )
    upload_column, info_column = st.columns([1.25, 1], gap="large")
    with upload_column:
        st.radio(
            "Yang dibuka",
            ["File .enc", "Teks"],
            key="decrypt_source",
            horizontal=True,
        )
        with st.form("decryption_form"):
            if st.session_state.decrypt_source == "Teks":
                st.text_area(
                    "Tempel teks terenkripsi (Base64 atau hex)",
                    key="decrypt_text",
                    height=140,
                    placeholder="Tempel teks hasil enkripsi Cyber Vault secara utuh",
                )
            else:
                uploaded_file = st.file_uploader(
                    "Pilih file terenkripsi",
                    type=["enc"],
                    key="decrypt_upload",
                )
                if uploaded_file is not None:
                    file_name, file_size = st.columns([2, 1])
                    file_name.metric("File terenkripsi", safe_filename(uploaded_file.name))
                    file_size.metric("Ukuran", format_size(uploaded_file.size))
            st.text_input(
                "Kunci / password",
                key="decrypt_key",
                type="password",
                placeholder="Masukkan kunci atau password",
                help="Gunakan kunci yang sama dengan saat enkripsi.",
            )
            st.caption("Setelah mengisi, klik tombol Dekripsi File di bawah.")
            st.form_submit_button(
                "🔓  Dekripsi File",
                type="primary",
                width="stretch",
                on_click=handle_decryption,
            )
    with info_column:
        st.markdown(
            """
            <div class="info-panel">
                <div class="eyebrow cyan">PEMULIHAN SANDI BLOK</div>
                <h3>Mode dan kunci harus sesuai</h3>
                <p>Cyber Vault memulihkan blok 4-bit sesuai mode yang tersimpan.
                Kunci atau mode yang salah dapat menghasilkan struktur hasil yang tidak valid.</p>
                <div class="callout">Tidak ada autentikasi tag pada metode sederhana ini.
                Kunci teks hanya diturunkan menjadi 4 bit, jadi ada 16 kemungkinan kunci:
                kunci yang salah kadang tetap lolos.</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    if st.session_state.decryption_error:
        st.error(st.session_state.decryption_error)
    if st.session_state.decrypted_download_name:
        st.success("Dekripsi berhasil. File asli berhasil dipulihkan.")
        st.download_button(
            "⬇  Unduh file hasil dekripsi",
            data=st.session_state.decrypted_download,
            file_name=st.session_state.decrypted_download_name,
            mime="application/octet-stream",
            type="primary",
            width="stretch",
        )
        st.caption(
            f"Ukuran hasil: {format_size(len(st.session_state.decrypted_download))}"
        )
        render_plaintext_preview(st.session_state.decrypted_download)

elif selected_page == "Activity History":
    st.markdown(
        '<p class="page-intro">Riwayat aktivitas Cyber Vault di perangkat ini. Kunci dan isi file '
        'tidak pernah dicatat.</p>',
        unsafe_allow_html=True,
    )
    action_column, count_column = st.columns([1, 4])
    with action_column:
        if st.button("🗑  Hapus semua riwayat", type="secondary"):
            try:
                clear_history()
                activity_records = []
                st.success("Riwayat berhasil dihapus.")
            except HistoryStoreError as error:
                st.error(str(error))
    with count_column:
        st.metric("Jumlah aktivitas", len(activity_records))

    if activity_records:
        st.dataframe(
            [
                {
                    "Tanggal & waktu": record.get("waktu", "—"),
                    "Nama file": record.get("nama_file", "—"),
                    "Jenis aktivitas": record.get("aktivitas", "—"),
                    "Status": record.get("status", "—"),
                }
                for record in activity_records
            ],
            hide_index=True,
            width="stretch",
        )
    else:
        st.info("Riwayat masih kosong.")

elif selected_page == "About Block Cipher":
    st.markdown(
        '<p class="page-intro">Konsep dan cara kerja ECB, CBC, dan CTR '
        'sesuai materi Pertemuan 9.</p>',
        unsafe_allow_html=True,
    )
    st.markdown(
        """
        <div class="concept-grid">
            <article><span>01 / DASAR</span><h3>Sandi Blok</h3>
            <p>Teks asli dibagi menjadi blok 4-bit. Kunci yang digunakan
            juga terdiri atas tepat 4 bit.</p></article>
            <article><span>02 / ECB</span><h3>Buku Kode Elektronik</h3>
            <p>Setiap blok dienkripsi sendiri dengan XOR terhadap kunci,
            lalu diputar satu posisi ke kiri.</p></article>
            <article><span>03 / CBC</span><h3>Perantaian Blok Sandi</h3>
            <p>Blok teks asli di-XOR dengan teks tersandi sebelumnya.
            Blok pertama menggunakan vektor inisialisasi 0000.</p></article>
            <article><span>04 / MASUKAN</span><h3>Teks Asli</h3>
            <p>Data sebelum dienkripsi. Di aplikasi ini, teks asli adalah
            isi file yang dipilih pengguna.</p></article>
            <article><span>05 / KELUARAN</span><h3>Teks Tersandi</h3>
            <p>Data hasil enkripsi yang tidak dapat dipahami tanpa proses
            dekripsi dengan kunci yang benar.</p></article>
            <article><span>06 / PROSES</span><h3>Enkripsi</h3>
            <p>Proses mengubah teks asli menjadi teks tersandi menggunakan
            algoritma dan kunci.</p></article>
            <article><span>07 / PROSES</span><h3>Dekripsi</h3>
            <p>ECB membalik rotasi lalu XOR dengan kunci. CBC menambahkan teks tersandi
            sebelumnya. CTR membentuk ulang aliran kunci dari pencacah.</p></article>
            <article><span>08 / CTR</span><h3>Mode Pencacah</h3>
            <p>Nilai pencacah 0001, 0010, 0011, dan seterusnya dienkripsi lalu
            digabungkan dengan teks asli menggunakan XOR.</p></article>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown("### Cara kerja Cyber Vault")
    step_one, step_two, step_three = st.columns(3)
    step_one.markdown(
        "**1 · Enkripsi blok**  \n"
        "Setiap blok teks asli 4-bit diproses sebagai P XOR K, kemudian "
        "hasilnya digeser satu posisi ke kiri."
    )
    step_two.markdown(
        "**2 · Tentukan mode**  \n"
        "ECB memproses blok secara terpisah. CBC menggunakan teks tersandi sebelumnya. "
        "CTR menghasilkan aliran kunci dari pencacah."
    )
    step_three.markdown(
        "**3 · Dekripsi**  \n"
        "Gunakan kunci dan mode yang sama. CTR dan ECB mengulang "
        "proses blok; CBC membalik blok lalu melakukan XOR dengan blok sebelumnya."
    )
    st.warning(
        "Metode ini mengikuti contoh edukatif Pertemuan 9. Metode ini bukan AES "
        "dan tidak menyediakan tag autentikasi untuk melindungi file produksi."
    )