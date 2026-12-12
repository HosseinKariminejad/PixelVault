```markdown
<div dir="rtl">

🌐 **زبان:** [English](./README.md) | فارسی

<div align="center">

# PixelVault

**استودیوی مینیمال و سریع مخفی‌سازی متن در تصویر با قابلیت رمزنگاری اختیاری**

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![PyQt5](https://img.shields.io/badge/GUI-PyQt5-41CD52?style=flat-square)
![Security](https://img.shields.io/badge/Crypto-Fernet%20%2B%20PBKDF2-0EA5E9?style=flat-square)
![Output](https://img.shields.io/badge/Format-Lossless%20PNG-6366F1?style=flat-square)

<!-- اختیاری: می‌توانید یک اسکرین‌شات تمیز از برنامه اینجا قرار دهید -->
<!-- <img src="./assets/preview.png" alt="پیش‌نمایش PixelVault" width="820" /> -->

</div>

---

## ویژگی‌های کلیدی

* **مخفی‌سازی سریع (2-Bit LSB):** تزریق داده در کانال‌های آبی و آلفا با خروجی بدون افت کیفیت `PNG`.
* **فشرده‌سازی و رمزنگاری اختیاری:** فشرده‌سازی با `zlib` و رمزنگاری اختیاری با `PBKDF2-HMAC-SHA256` (۲۰۰٬۰۰۰ تکرار) + `Fernet`.
* **تجربه کاربری روان:** کشیدن و رها کردن تصویر (Drag & Drop)، شمارنده لحظه‌ای کاراکتر و ظرفیت، پردازش در نخ جداگانه و کپی سریع متن.
* **شخصی‌سازی ظاهر:** دارای تم‌های `Dark`، `Light` و `Blue`، تنظیم فونت و اندازه با ذخیره در `steg_settings.json` و تب چیت‌شیت دستورات لینوکس و ویندوز.

---

## نصب و اجرا

```bash
pip install PyQt5 Pillow numpy cryptography
python Invisibleink.py