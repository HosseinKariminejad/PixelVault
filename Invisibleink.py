import sys
import os
import json
import zlib
import struct
import base64
import secrets
import numpy as np

from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QPixmap, QFont
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QTextEdit, QLabel, QFileDialog, QTabWidget, QMessageBox,
    QLineEdit, QGroupBox, QScrollArea, QComboBox, QStatusBar,
    QCheckBox, QProgressBar, QSplitter, QFontComboBox, QSpinBox,
    QFrame, QAction
)
from PIL import Image
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet


SETTINGS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "steg_settings.json")
MAGIC_HEADER = b"STG2"


# ==========================================
# بخش ۱: رمزنگاری، فشرده‌سازی و استگانوگرافی سریع
# ==========================================
def derive_key_from_password(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def pack_payload(text: str, password: str = "") -> bytes:
    compressed_data = zlib.compress(text.encode("utf-8"), level=9)
    if password:
        salt = secrets.token_bytes(16)
        key = derive_key_from_password(password, salt)
        encrypted_data = Fernet(key).encrypt(compressed_data)
        flag = b"\x01"
        header = MAGIC_HEADER + flag + salt + struct.pack(">I", len(encrypted_data))
        return header + encrypted_data
    else:
        flag = b"\x00"
        header = MAGIC_HEADER + flag + struct.pack(">I", len(compressed_data))
        return header + compressed_data


def unpack_payload(raw_bytes: bytes, password: str = "") -> str:
    if len(raw_bytes) < 9 or raw_bytes[:4] != MAGIC_HEADER:
        raise ValueError("داده مخفی معتبری در این تصویر یافت نشد.")

    flag = raw_bytes[4]
    if flag == 1:
        if not password:
            raise PermissionError("PASSWORD_REQUIRED")
        if len(raw_bytes) < 25:
            raise ValueError("ساختار داده آسیب دیده است.")
        salt = raw_bytes[5:21]
        data_len = struct.unpack(">I", raw_bytes[21:25])[0]
        encrypted_data = raw_bytes[25:25 + data_len]
        key = derive_key_from_password(password, salt)
        try:
            compressed_data = Fernet(key).decrypt(encrypted_data)
        except Exception:
            raise ValueError("رمز عبور اشتباه است یا فایل دستکاری شده است.")
    elif flag == 0:
        data_len = struct.unpack(">I", raw_bytes[5:9])[0]
        compressed_data = raw_bytes[9:9 + data_len]
    else:
        raise ValueError("فرمت داده ناشناخته است.")

    return zlib.decompress(compressed_data).decode("utf-8")


def encode_image_fast(image_path: str, payload: bytes, output_path: str):
    img = Image.open(image_path).convert("RGBA")
    arr = np.array(img, dtype=np.uint8)
    h, w, _ = arr.shape

    capacity_bytes = (h * w * 2) // 8
    if len(payload) > capacity_bytes:
        raise ValueError(
            f"حجم متن بیشتر از ظرفیت تصویر است!\n"
            f"ظرفیت تصویر: {capacity_bytes:,} بایت | حجم مورد نیاز: {len(payload):,} بایت"
        )

    payload_arr = np.frombuffer(payload, dtype=np.uint8)
    bits = np.unpackbits(payload_arr)

    ba_flat = arr[:, :, 2:4].ravel()
    n_bits = len(bits)
    ba_flat[:n_bits] = (ba_flat[:n_bits] & 0xFE) | bits

    arr[:, :, 2:4] = ba_flat.reshape((h, w, 2))
    out_img = Image.fromarray(arr, "RGBA")
    out_img.save(output_path, "PNG", optimize=True)


def decode_image_fast(image_path: str) -> bytes:
    img = Image.open(image_path).convert("RGBA")
    arr = np.array(img, dtype=np.uint8)
    ba_flat = arr[:, :, 2:4].ravel()

    if len(ba_flat) < 200:
        raise ValueError("تصویر بیش از حد کوچک است.")

    header_bits = ba_flat[:200] & 1
    header_bytes = np.packbits(header_bits).tobytes()

    if header_bytes[:4] != MAGIC_HEADER:
        raise ValueError("هیچ پیام مخفی‌شده‌ای در این تصویر وجود ندارد.")

    flag = header_bytes[4]
    if flag == 1:
        data_len = struct.unpack(">I", header_bytes[21:25])[0]
        total_bytes = 25 + data_len
    elif flag == 0:
        data_len = struct.unpack(">I", header_bytes[5:9])[0]
        total_bytes = 9 + data_len
    else:
        raise ValueError("هدر تصویر نامعتبر است.")

    total_bits = total_bytes * 8
    if total_bits > len(ba_flat):
        raise ValueError("داده‌های تصویر ناقص یا خراب هستند.")

    msg_bits = ba_flat[:total_bits] & 1
    return np.packbits(msg_bits).tobytes()


# ==========================================
# بخش ۲: نخ‌های پردازشی (Worker Threads)
# ==========================================
class EncodeWorker(QThread):
    finished = pyqtSignal(str)
    error = pyqtSignal(str)

    def __init__(self, img_path, text, password, save_path):
        super().__init__()
        self.img_path = img_path
        self.text = text
        self.password = password
        self.save_path = save_path

    def run(self):
        try:
            payload = pack_payload(self.text, self.password)
            encode_image_fast(self.img_path, payload, self.save_path)
            self.finished.emit(self.save_path)
        except Exception as e:
            self.error.emit(str(e))


class DecodeWorker(QThread):
    finished = pyqtSignal(str, bool)
    password_needed = pyqtSignal()
    error = pyqtSignal(str)

    def __init__(self, img_path, password):
        super().__init__()
        self.img_path = img_path
        self.password = password

    def run(self):
        try:
            raw_bytes = decode_image_fast(self.img_path)
            is_encrypted = (raw_bytes[4] == 1)
            text = unpack_payload(raw_bytes, self.password)
            self.finished.emit(text, is_encrypted)
        except PermissionError:
            self.password_needed.emit()
        except Exception as e:
            self.error.emit(str(e))


# ==========================================
# بخش ۳: ویجت پیش‌نمایش با Drag & Drop
# ==========================================
class DropImageLabel(QLabel):
    imageDropped = pyqtSignal(str)

    def __init__(self, placeholder_text: str):
        super().__init__(placeholder_text)
        self.setAlignment(Qt.AlignCenter)
        self.setAcceptDrops(True)
        self.setMinimumHeight(230)
        self.setObjectName("DropArea")

    def dragEnterEvent(self, event):
        if event.mimeData().hasUrls():
            urls = event.mimeData().urls()
            if urls and urls[0].toLocalFile().lower().endswith(('.png', '.jpg', '.jpeg', '.bmp', '.webp')):
                event.acceptProposedAction()
                self.setProperty("dragActive", True)
                self.style().polish(self)

    def dragLeaveEvent(self, event):
        self.setProperty("dragActive", False)
        self.style().polish(self)

    def dropEvent(self, event):
        self.setProperty("dragActive", False)
        self.style().polish(self)
        urls = event.mimeData().urls()
        if urls:
            self.imageDropped.emit(urls[0].toLocalFile())


# ==========================================
# بخش ۴: پنجره اصلی برنامه
# ==========================================
class StegApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Steganography Studio — مخفی‌سازی سریع و حرفه‌ای در تصویر")
        self.resize(1120, 740)
        self.setLayoutDirection(Qt.RightToLeft)

        self.encode_image_path = None
        self.decode_image_path = None
        self.encode_image_capacity = 0

        self.settings = self._load_settings()
        self.current_theme = self.settings.get("theme", "Dark")
        self.current_font_family = self.settings.get("font_family", QApplication.font().family())
        self.current_font_size = self.settings.get("font_size", 11)

        self._build_menu_bar()

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(False)
        self.setCentralWidget(self.tabs)

        self.status = QStatusBar()
        self.progress = QProgressBar()
        self.progress.setMaximumWidth(180)
        self.progress.setTextVisible(False)
        self.progress.hide()
        self.status.addPermanentWidget(self.progress)
        self.setStatusBar(self.status)

        self._build_encode_tab()
        self._build_decode_tab()
        self._build_cheatsheet_tab()
        self._build_settings_tab()

        self.apply_font(self.current_font_family, self.current_font_size, save=False)
        self.apply_theme(self.current_theme, save=False)

    # -------- ذخیره و بارگذاری تنظیمات --------
    def _load_settings(self) -> dict:
        if os.path.exists(SETTINGS_FILE):
            try:
                with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_settings(self):
        data = {
            "theme": self.current_theme,
            "font_family": self.current_font_family,
            "font_size": self.current_font_size,
        }
        try:
            with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    # -------- نوار منو --------
    def _build_menu_bar(self):
        menubar = self.menuBar()
        file_menu = menubar.addMenu("فایل")

        open_enc_action = QAction("انتخاب تصویر برای مخفی‌سازی...", self)
        open_enc_action.triggered.connect(lambda: (self.tabs.setCurrentIndex(0), self._encode_select_dialog()))
        file_menu.addAction(open_enc_action)

        open_dec_action = QAction("انتخاب تصویر برای استخراج...", self)
        open_dec_action.triggered.connect(lambda: (self.tabs.setCurrentIndex(1), self._decode_select_dialog()))
        file_menu.addAction(open_dec_action)

        file_menu.addSeparator()

        exit_action = QAction("خروج", self)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)

        view_menu = menubar.addMenu("نمایش")
        settings_action = QAction("تنظیمات فونت و تم", self)
        settings_action.triggered.connect(lambda: self.tabs.setCurrentIndex(3))
        view_menu.addAction(settings_action)

    # -------- اعمال فونت و تم --------
    def apply_font(self, family: str, size: int, save: bool = True):
        self.current_font_family = family
        self.current_font_size = size
        app = QApplication.instance()
        font = QFont(family, size)
        app.setFont(font)
        self.setFont(font)

        for widget in self.findChildren(QWidget):
            widget.setFont(font)

        if save:
            self._save_settings()
            self.status.showMessage(f"فونت «{family}» با اندازه {size} اعمال شد.", 3000)

    def apply_theme(self, name: str, save: bool = True):
        self.current_theme = name
        if name == "Light":
            style = """
            QMainWindow { background-color: #f1f5f9; }
            QMenuBar { background-color: #ffffff; color: #0f172a; border-bottom: 1px solid #e2e8f0; padding: 4px; }
            QMenuBar::item:selected { background-color: #e2e8f0; border-radius: 4px; }
            QMenu { background-color: #ffffff; color: #0f172a; border: 1px solid #cbd5e1; }
            QMenu::item:selected { background-color: #2563eb; color: #ffffff; }
            QTabWidget::pane {
                border: 1px solid #cbd5e1; background: #f8fafc;
                border-radius: 8px; top: -1px;
            }
            QTabBar { qproperty-alignment: AlignRight; }
            QTabBar::tab {
                padding: 9px 22px; min-width: 90px; background: #e2e8f0; color: #334155;
                border: 1px solid #cbd5e1; border-bottom: none;
                border-top-left-radius: 8px; border-top-right-radius: 8px; margin-right: 4px;
            }
            QTabBar::tab:selected { background: #2563eb; color: #ffffff; border-color: #2563eb; font-weight: bold; }
            QGroupBox, QFrame#Card {
                background-color: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px;
                margin-top: 16px; padding: 14px 12px 12px 12px; color: #0f172a;
            }
            QGroupBox::title {
                subcontrol-origin: margin; subcontrol-position: top right;
                right: 14px; top: 4px; padding: 0 6px; font-weight: bold; color: #1e40af;
            }
            QLabel, QCheckBox { color: #1e293b; }
            QLabel#MutedHint { color: #64748b; }
            QTextEdit, QLineEdit, QComboBox, QFontComboBox, QSpinBox {
                background-color: #f8fafc; color: #0f172a; border: 1px solid #cbd5e1;
                border-radius: 8px; padding: 7px 10px;
            }
            QTextEdit:focus, QLineEdit:focus, QComboBox:focus, QFontComboBox:focus, QSpinBox:focus {
                border: 1.5px solid #2563eb; background-color: #ffffff;
            }
            QPushButton {
                background-color: #2563eb; color: #ffffff; border: none;
                border-radius: 8px; padding: 9px 18px; font-weight: bold;
            }
            QPushButton:hover { background-color: #1d4ed8; }
            QPushButton:pressed { background-color: #1e40af; }
            QPushButton#SecondaryBtn { background-color: #e2e8f0; color: #1e293b; }
            QPushButton#SecondaryBtn:hover { background-color: #cbd5e1; }
            QLabel#DropArea {
                border: 2px dashed #94a3b8; border-radius: 10px;
                background-color: #f8fafc; color: #475569; padding: 14px;
            }
            QLabel#DropArea[dragActive="true"] {
                border: 2px dashed #2563eb; background-color: #eff6ff; color: #1d4ed8;
            }
            QStatusBar { background-color: #ffffff; color: #334155; border-top: 1px solid #e2e8f0; }
            """
        elif name == "Blue":
            style = """
            QMainWindow { background-color: #07162b; }
            QMenuBar { background-color: #0c2240; color: #e0f2fe; border-bottom: 1px solid #1e3a5f; padding: 4px; }
            QMenuBar::item:selected { background-color: #1e3a5f; border-radius: 4px; }
            QMenu { background-color: #0c2240; color: #e0f2fe; border: 1px solid #1e3a5f; }
            QMenu::item:selected { background-color: #0284c7; color: #ffffff; }
            QTabWidget::pane {
                border: 1px solid #1e3a5f; background: #0a1e38;
                border-radius: 8px; top: -1px;
            }
            QTabBar { qproperty-alignment: AlignRight; }
            QTabBar::tab {
                padding: 9px 22px; min-width: 90px; background: #102a4c; color: #93c5fd;
                border: 1px solid #1e3a5f; border-bottom: none;
                border-top-left-radius: 8px; border-top-right-radius: 8px; margin-right: 4px;
            }
            QTabBar::tab:selected { background: #0ea5e9; color: #041122; border-color: #0ea5e9; font-weight: bold; }
            QGroupBox, QFrame#Card {
                background-color: #0d2444; border: 1px solid #1d3f6e; border-radius: 8px;
                margin-top: 16px; padding: 14px 12px 12px 12px; color: #e0f2fe;
            }
            QGroupBox::title {
                subcontrol-origin: margin; subcontrol-position: top right;
                right: 14px; top: 4px; padding: 0 6px; font-weight: bold; color: #38bdf8;
            }
            QLabel, QCheckBox { color: #e0f2fe; }
            QLabel#MutedHint { color: #7dd3fc; }
            QTextEdit, QLineEdit, QComboBox, QFontComboBox, QSpinBox {
                background-color: #091b33; color: #f0f9ff; border: 1px solid #254e85;
                border-radius: 8px; padding: 7px 10px;
            }
            QTextEdit:focus, QLineEdit:focus, QComboBox:focus, QFontComboBox:focus, QSpinBox:focus {
                border: 1.5px solid #38bdf8;
            }
            QPushButton {
                background-color: #0ea5e9; color: #041122; border: none;
                border-radius: 8px; padding: 9px 18px; font-weight: bold;
            }
            QPushButton:hover { background-color: #38bdf8; }
            QPushButton:pressed { background-color: #0284c7; color: #ffffff; }
            QPushButton#SecondaryBtn { background-color: #17355e; color: #e0f2fe; }
            QPushButton#SecondaryBtn:hover { background-color: #21497d; }
            QLabel#DropArea {
                border: 2px dashed #2b5b99; border-radius: 10px;
                background-color: #08182e; color: #93c5fd; padding: 14px;
            }
            QLabel#DropArea[dragActive="true"] {
                border: 2px dashed #38bdf8; background-color: #112e54; color: #ffffff;
            }
            QStatusBar { background-color: #0c2240; color: #bae6fd; border-top: 1px solid #1e3a5f; }
            """
        else:  # Dark
            style = """
            QMainWindow { background-color: #111318; }
            QMenuBar { background-color: #181b22; color: #e2e8f0; border-bottom: 1px solid #262b36; padding: 4px; }
            QMenuBar::item:selected { background-color: #262b36; border-radius: 4px; }
            QMenu { background-color: #181b22; color: #e2e8f0; border: 1px solid #2e3545; }
            QMenu::item:selected { background-color: #3b82f6; color: #ffffff; }
            QTabWidget::pane {
                border: 1px solid #262b36; background: #15181f;
                border-radius: 8px; top: -1px;
            }
            QTabBar { qproperty-alignment: AlignRight; }
            QTabBar::tab {
                padding: 9px 22px; min-width: 90px; background: #1c2029; color: #94a3b8;
                border: 1px solid #262b36; border-bottom: none;
                border-top-left-radius: 8px; border-top-right-radius: 8px; margin-right: 4px;
            }
            QTabBar::tab:selected { background: #3b82f6; color: #ffffff; border-color: #3b82f6; font-weight: bold; }
            QGroupBox, QFrame#Card {
                background-color: #181b22; border: 1px solid #262b36; border-radius: 8px;
                margin-top: 16px; padding: 14px 12px 12px 12px; color: #f1f5f9;
            }
            QGroupBox::title {
                subcontrol-origin: margin; subcontrol-position: top right;
                right: 14px; top: 4px; padding: 0 6px; font-weight: bold; color: #60a5fa;
            }
            QLabel, QCheckBox { color: #e2e8f0; }
            QLabel#MutedHint { color: #94a3b8; }
            QTextEdit, QLineEdit, QComboBox, QFontComboBox, QSpinBox {
                background-color: #111318; color: #f8fafc; border: 1px solid #2e3545;
                border-radius: 8px; padding: 7px 10px;
            }
            QTextEdit:focus, QLineEdit:focus, QComboBox:focus, QFontComboBox:focus, QSpinBox:focus {
                border: 1.5px solid #3b82f6;
            }
            QPushButton {
                background-color: #3b82f6; color: #ffffff; border: none;
                border-radius: 8px; padding: 9px 18px; font-weight: bold;
            }
            QPushButton:hover { background-color: #2563eb; }
            QPushButton:pressed { background-color: #1d4ed8; }
            QPushButton#SecondaryBtn { background-color: #262b36; color: #e2e8f0; }
            QPushButton#SecondaryBtn:hover { background-color: #323947; }
            QLabel#DropArea {
                border: 2px dashed #374151; border-radius: 10px;
                background-color: #13161c; color: #9ca3af; padding: 14px;
            }
            QLabel#DropArea[dragActive="true"] {
                border: 2px dashed #3b82f6; background-color: #172554; color: #eff6ff;
            }
            QStatusBar { background-color: #181b22; color: #cbd5e1; border-top: 1px solid #262b36; }
            """
        self.setStyleSheet(style)
        if save:
            self._save_settings()
            self.status.showMessage(f"تم «{name}» اعمال شد.", 3000)

    # -------- تب ۱: مخفی‌سازی --------
    def _build_encode_tab(self):
        tab = QWidget()
        main_layout = QVBoxLayout(tab)
        main_layout.setContentsMargins(14, 14, 14, 14)
        main_layout.setSpacing(12)

        splitter = QSplitter(Qt.Horizontal)

        left_box = QGroupBox("۱. تصویر میزبان")
        left_layout = QVBoxLayout(left_box)
        left_layout.setSpacing(10)

        self.encode_preview = DropImageLabel("تصویر را اینجا بکشید و رها کنید\nیا از دکمه زیر انتخاب نمایید")
        self.encode_preview.imageDropped.connect(self._load_encode_image)
        left_layout.addWidget(self.encode_preview)

        self.capacity_label = QLabel("ظرفیت تصویر: هنوز تصویری انتخاب نشده است")
        self.capacity_label.setObjectName("MutedHint")
        self.capacity_label.setAlignment(Qt.AlignCenter)
        left_layout.addWidget(self.capacity_label)

        self.select_image_btn = QPushButton("انتخاب تصویر از سیستم")
        self.select_image_btn.setObjectName("SecondaryBtn")
        self.select_image_btn.clicked.connect(self._encode_select_dialog)
        left_layout.addWidget(self.select_image_btn)

        right_box = QGroupBox("۲. متن مخفی و امنیت")
        right_layout = QVBoxLayout(right_box)
        right_layout.setSpacing(10)

        self.text_edit = QTextEdit()
        self.text_edit.setPlaceholderText("متن خود را برای مخفی‌سازی داخل تصویر بنویسید...")
        self.text_edit.textChanged.connect(self._update_char_counter)
        right_layout.addWidget(self.text_edit)

        self.char_count_label = QLabel("\u202bتعداد کاراکتر: 0 | حجم خام: 0 بایت\u202c")
        self.char_count_label.setObjectName("MutedHint")
        right_layout.addWidget(self.char_count_label)

        self.use_password_cb = QCheckBox("محافظت از متن با رمز عبور (اختیاری — پیش‌فرض بدون رمز)")
        self.use_password_cb.setChecked(False)
        self.use_password_cb.toggled.connect(self._toggle_encode_password)
        right_layout.addWidget(self.use_password_cb)

        pass_row = QHBoxLayout()
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.Password)
        self.password_edit.setPlaceholderText("رمز عبور (فقط در صورت فعال بودن تیک بالا)")
        self.password_edit.setEnabled(False)
        pass_row.addWidget(self.password_edit)

        self.show_pass_btn = QPushButton("نمایش")
        self.show_pass_btn.setObjectName("SecondaryBtn")
        self.show_pass_btn.setCheckable(True)
        self.show_pass_btn.setEnabled(False)
        self.show_pass_btn.toggled.connect(
            lambda checked: self.password_edit.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password)
        )
        pass_row.addWidget(self.show_pass_btn)
        right_layout.addLayout(pass_row)

        splitter.addWidget(left_box)
        splitter.addWidget(right_box)
        splitter.setSizes([460, 600])
        main_layout.addWidget(splitter)

        bottom_row = QHBoxLayout()
        clear_btn = QPushButton("پاک کردن فرم")
        clear_btn.setObjectName("SecondaryBtn")
        clear_btn.clicked.connect(self._clear_encode_form)
        bottom_row.addWidget(clear_btn)

        self.encode_btn = QPushButton("\u202bمخفی‌سازی متن و ذخیره تصویر (PNG)\u202c")
        self.encode_btn.clicked.connect(self._encode_run)
        bottom_row.addWidget(self.encode_btn, stretch=2)

        main_layout.addLayout(bottom_row)
        self.tabs.addTab(tab, "مخفی‌سازی")

    def _toggle_encode_password(self, checked: bool):
        self.password_edit.setEnabled(checked)
        self.show_pass_btn.setEnabled(checked)
        if not checked:
            self.password_edit.clear()

    def _encode_select_dialog(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "انتخاب تصویر", "", "Images (*.png *.jpg *.jpeg *.bmp *.webp)"
        )
        if path:
            self._load_encode_image(path)

    def _load_encode_image(self, path: str):
        try:
            with Image.open(path) as img:
                w, h = img.size
                self.encode_image_capacity = max(0, ((w * h * 2) // 8) - 30)
            self.encode_image_path = path
            self._set_preview(self.encode_preview, path)
            self.capacity_label.setText(
                f"\u202bابعاد: {w}×{h} | ظرفیت تقریبی: {self.encode_image_capacity:,} بایت\u202c"
            )
            self._update_char_counter()
            self.status.showMessage(f"تصویر بارگذاری شد: {os.path.basename(path)}", 4000)
        except Exception as e:
            QMessageBox.critical(self, "خطا", f"خواندن تصویر ناموفق بود:\n{e}")

    def _update_char_counter(self):
        text = self.text_edit.toPlainText()
        raw_len = len(text.encode("utf-8"))
        if self.encode_image_capacity > 0:
            self.char_count_label.setText(
                f"\u202bتعداد کاراکتر: {len(text):,} | حجم خام: {raw_len:,} بایت از {self.encode_image_capacity:,} بایت\u202c"
            )
        else:
            self.char_count_label.setText(f"\u202bتعداد کاراکتر: {len(text):,} | حجم خام: {raw_len:,} بایت\u202c")

    def _clear_encode_form(self):
        self.text_edit.clear()
        self.password_edit.clear()
        self.encode_image_path = None
        self.encode_image_capacity = 0
        self.encode_preview.clear()
        self.encode_preview.setText("تصویر را اینجا بکشید و رها کنید\nیا از دکمه زیر انتخاب نمایید")
        self.capacity_label.setText("ظرفیت تصویر: هنوز تصویری انتخاب نشده است")

    def _encode_run(self):
        if not self.encode_image_path or not os.path.exists(self.encode_image_path):
            QMessageBox.warning(self, "هشدار", "لطفاً ابتدا یک تصویر انتخاب کنید.")
            return

        text = self.text_edit.toPlainText()
        if not text.strip():
            QMessageBox.warning(self, "هشدار", "متن مورد نظر برای مخفی‌سازی خالی است.")
            return

        password = ""
        if self.use_password_cb.isChecked():
            password = self.password_edit.text()
            if not password:
                QMessageBox.warning(self, "هشدار", "تیک رمز عبور فعال است؛ رمز عبور را وارد کنید.")
                return

        default_name = os.path.splitext(os.path.basename(self.encode_image_path))[0] + "_hidden.png"
        save_path, _ = QFileDialog.getSaveFileName(self, "ذخیره تصویر خروجی", default_name, "PNG Files (*.png)")
        if not save_path:
            return

        self._set_busy(True, "در حال مخفی‌سازی متن...")
        self.worker = EncodeWorker(self.encode_image_path, text, password, save_path)
        self.worker.finished.connect(self._on_encode_success)
        self.worker.error.connect(self._on_worker_error)
        self.worker.start()

    def _on_encode_success(self, save_path: str):
        self._set_busy(False, f"ذخیره شد: {save_path}")
        QMessageBox.information(self, "موفق", "متن با موفقیت در تصویر مخفی و ذخیره شد.")

    # -------- تب ۲: استخراج --------
    def _build_decode_tab(self):
        tab = QWidget()
        main_layout = QVBoxLayout(tab)
        main_layout.setContentsMargins(14, 14, 14, 14)
        main_layout.setSpacing(12)

        splitter = QSplitter(Qt.Horizontal)

        left_box = QGroupBox("۱. تصویر حاوی متن")
        left_layout = QVBoxLayout(left_box)
        left_layout.setSpacing(10)

        self.decode_preview = DropImageLabel("تصویر را اینجا بکشید و رها کنید\nیا از دکمه زیر انتخاب نمایید")
        self.decode_preview.imageDropped.connect(self._load_decode_image)
        left_layout.addWidget(self.decode_preview)

        self.select_decode_image_btn = QPushButton("انتخاب تصویر")
        self.select_decode_image_btn.setObjectName("SecondaryBtn")
        self.select_decode_image_btn.clicked.connect(self._decode_select_dialog)
        left_layout.addWidget(self.select_decode_image_btn)

        right_box = QGroupBox("۲. متن استخراج شده")
        right_layout = QVBoxLayout(right_box)
        right_layout.setSpacing(10)

        pass_row = QHBoxLayout()
        self.decode_password_edit = QLineEdit()
        self.decode_password_edit.setEchoMode(QLineEdit.Password)
        self.decode_password_edit.setPlaceholderText("رمز عبور (فقط اگر تصویر رمز داشته باشد)")
        pass_row.addWidget(self.decode_password_edit)

        self.decode_btn = QPushButton("استخراج متن")
        self.decode_btn.clicked.connect(self._decode_run)
        pass_row.addWidget(self.decode_btn)
        right_layout.addLayout(pass_row)

        self.result_text = QTextEdit()
        self.result_text.setReadOnly(True)
        self.result_text.setPlaceholderText("متن استخراج شده اینجا نمایش داده می‌شود...")
        right_layout.addWidget(self.result_text)

        copy_row = QHBoxLayout()
        copy_btn = QPushButton("کپی کردن متن")
        copy_btn.setObjectName("SecondaryBtn")
        copy_btn.clicked.connect(self._copy_decoded_text)
        copy_row.addWidget(copy_btn)
        right_layout.addLayout(copy_row)

        splitter.addWidget(left_box)
        splitter.addWidget(right_box)
        splitter.setSizes([460, 600])
        main_layout.addWidget(splitter)

        self.tabs.addTab(tab, "استخراج")

    def _decode_select_dialog(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "انتخاب تصویر", "", "PNG Images (*.png);;All Images (*.png *.jpg *.jpeg *.bmp)"
        )
        if path:
            self._load_decode_image(path)

    def _load_decode_image(self, path: str):
        self.decode_image_path = path
        self._set_preview(self.decode_preview, path)
        self.status.showMessage(f"تصویر انتخاب شد: {os.path.basename(path)}", 4000)
        self._decode_run(auto_triggered=True)

    def _decode_run(self, auto_triggered=False):
        if not self.decode_image_path or not os.path.exists(self.decode_image_path):
            if not auto_triggered:
                QMessageBox.warning(self, "هشدار", "ابتدا یک تصویر انتخاب کنید.")
            return

        password = self.decode_password_edit.text()
        self._set_busy(True, "در حال استخراج متن...")
        self.decode_worker = DecodeWorker(self.decode_image_path, password)
        self.decode_worker.finished.connect(self._on_decode_success)
        self.decode_worker.password_needed.connect(lambda: self._on_password_needed(auto_triggered))
        self.decode_worker.error.connect(lambda err: self._on_worker_error(err, silent=auto_triggered))
        self.decode_worker.start()

    def _on_decode_success(self, text: str, was_encrypted: bool):
        self._set_busy(False, "استخراج متن انجام شد.")
        self.result_text.setPlainText(text)
        mode_str = "با رمز عبور" if was_encrypted else "بدون رمز عبور"
        self.status.showMessage(f"متن ({mode_str}) استخراج شد.", 6000)

    def _on_password_needed(self, auto_triggered: bool):
        self._set_busy(False, "این تصویر رمز عبور دارد.")
        self.decode_password_edit.setFocus()
        if not auto_triggered:
            QMessageBox.warning(self, "رمز عبور لازم است", "این تصویر رمزگذاری شده است؛ رمز عبور را وارد کنید.")

    def _copy_decoded_text(self):
        text = self.result_text.toPlainText()
        if text:
            QApplication.clipboard().setText(text)
            self.status.showMessage("متن در کلیپ‌بورد کپی شد.", 3000)

    def _on_worker_error(self, err_msg: str, silent=False):
        self._set_busy(False, "خطا در پردازش.")
        if not silent:
            QMessageBox.critical(self, "خطا", err_msg)

    def _set_busy(self, busy: bool, message: str):
        self.encode_btn.setEnabled(not busy)
        self.decode_btn.setEnabled(not busy)
        if busy:
            self.progress.setRange(0, 0)
            self.progress.show()
        else:
            self.progress.hide()
        self.status.showMessage(message)

    # -------- تب ۳: چیت‌شیت لینوکس ↔ ویندوز --------
    def _build_cheatsheet_tab(self):
        tab = QWidget()
        outer_layout = QVBoxLayout(tab)
        outer_layout.setContentsMargins(14, 14, 14, 14)

        desc = QLabel("مرجع سریع دستورات رایج لینوکس و ویندوز برای مدیریت فایل، مسیر، شبکه و پردازش:")
        desc.setObjectName("MutedHint")
        desc.setWordWrap(True)
        outer_layout.addWidget(desc)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        outer_layout.addWidget(scroll)

        container = QWidget()
        scroll.setWidget(container)
        layout = QVBoxLayout(container)
        layout.setSpacing(10)

        def add_section(title, rows):
            box = QGroupBox(title)
            bl = QVBoxLayout(box)
            bl.setSpacing(6)
            for label, linux_cmd, windows_cmd in rows:
                row = QLabel(f"• {label}  |  Linux: {linux_cmd}  |  Windows: {windows_cmd}")
                row.setTextInteractionFlags(Qt.TextSelectableByMouse)
                row.setWordWrap(True)
                bl.addWidget(row)
            layout.addWidget(box)

        add_section("مسیرها و پیمایش", [
            ("مسیر فعلی", "pwd", "cd"),
            ("فهرست فایل‌ها", "ls -la", "dir"),
            ("تغییر مسیر", "cd /var/log", "cd C:\\Windows\\Logs"),
            ("نمایش فایل", "cat file.txt", "type file.txt"),
        ])

        add_section("کپی، جابجایی و حذف", [
            ("کپی فایل", "cp src dst", "copy src dst"),
            ("جابجایی/تغییرنام", "mv old new", "move old new"),
            ("حذف فایل", "rm file.txt", "del file.txt"),
            ("حذف پوشه", "rm -r folder", "rmdir /s /q folder"),
        ])

        add_section("جستجو، پردازش و شبکه", [
            ("جستجو در متن", "grep -R 'pattern' .", "findstr /S /I /C:\"pattern\" ."),
            ("پردازش‌ها", "ps aux | grep python", "tasklist | findstr python"),
            ("پینگ و پورت‌ها", "ping host / ss -tulnp", "ping host / netstat -ano"),
        ])

        self.tabs.addTab(tab, "چیت‌شیت")

    # -------- تب ۴: تنظیمات (تم + فونت سیستم + سایز) --------
    def _build_settings_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(14)

        font_box = QGroupBox("تنظیمات فونت برنامه")
        font_layout = QVBoxLayout(font_box)
        font_layout.setSpacing(12)

        font_row = QHBoxLayout()
        font_row.addWidget(QLabel("انتخاب فونت سیستم:"))

        self.font_combo = QFontComboBox()
        self.font_combo.setCurrentFont(QFont(self.current_font_family))
        self.font_combo.currentFontChanged.connect(self._on_font_changed)
        font_row.addWidget(self.font_combo, stretch=2)

        font_row.addWidget(QLabel("اندازه فونت:"))
        self.font_size_spin = QSpinBox()
        self.font_size_spin.setRange(8, 24)
        self.font_size_spin.setValue(self.current_font_size)
        self.font_size_spin.valueChanged.connect(self._on_font_size_changed)
        font_row.addWidget(self.font_size_spin)

        font_layout.addLayout(font_row)

        self.font_sample_label = QLabel("نمونه نمایش متن فارسی و انگلیسی — Sample English & فارسی 1234")
        self.font_sample_label.setAlignment(Qt.AlignCenter)
        font_layout.addWidget(self.font_sample_label)

        layout.addWidget(font_box)

        theme_box = QGroupBox("تنظیمات ظاهر و تم")
        theme_layout = QHBoxLayout(theme_box)
        theme_layout.addWidget(QLabel("تم رابط کاربری:"))

        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["Dark", "Light", "Blue"])
        self.theme_combo.setCurrentText(self.current_theme)
        self.theme_combo.currentIndexChanged.connect(
            lambda: self.apply_theme(self.theme_combo.currentText(), save=True)
        )
        theme_layout.addWidget(self.theme_combo, stretch=1)

        reset_btn = QPushButton("بازنشانی پیش‌فرض")
        reset_btn.setObjectName("SecondaryBtn")
        reset_btn.clicked.connect(self._reset_appearance)
        theme_layout.addWidget(reset_btn)

        layout.addWidget(theme_box)
        layout.addStretch()

        self.tabs.addTab(tab, "تنظیمات")

    def _on_font_changed(self, qfont: QFont):
        self.apply_font(qfont.family(), self.font_size_spin.value(), save=True)

    def _on_font_size_changed(self, size: int):
        self.apply_font(self.font_combo.currentFont().family(), size, save=True)

    def _reset_appearance(self):
        default_font = QApplication.font().family()
        self.font_combo.setCurrentFont(QFont(default_font))
        self.font_size_spin.setValue(11)
        self.theme_combo.setCurrentText("Dark")
        self.apply_font(default_font, 11, save=False)
        self.apply_theme("Dark", save=True)

    # -------- ابزارهای کمکی --------
    def _set_preview(self, label: QLabel, path: str):
        pix = QPixmap(path)
        if pix.isNull():
            label.setText("پیش‌نمایش در دسترس نیست.")
            return
        label.setPixmap(pix.scaled(
            max(200, label.width() - 20),
            max(180, label.height() - 20),
            Qt.KeepAspectRatio,
            Qt.SmoothTransformation
        ))

    def resizeEvent(self, event):
        if self.encode_image_path and os.path.exists(self.encode_image_path):
            self._set_preview(self.encode_preview, self.encode_image_path)
        if self.decode_image_path and os.path.exists(self.decode_image_path):
            self._set_preview(self.decode_preview, self.decode_image_path)
        super().resizeEvent(event)


def main():
    app = QApplication(sys.argv)
    app.setFont(QFont("Tahoma", 11))

    window = StegApp()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()