🌐 **Language:** English | [فارسی](./README.fa.md)

<div align="center">

# PixelVault

**Minimalist & fast image steganography studio with optional encryption.**

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![PyQt5](https://img.shields.io/badge/GUI-PyQt5-41CD52?style=flat-square)
![Security](https://img.shields.io/badge/Crypto-Fernet%20%2B%20PBKDF2-0EA5E9?style=flat-square)
![Output](https://img.shields.io/badge/Format-Lossless%20PNG-6366F1?style=flat-square)

<!-- Optional: Add a clean screenshot or banner below -->
<!-- <img src="./assets/preview.png" alt="PixelVault Preview" width="820" /> -->

</div>

---

## Highlights

- **Fast 2-Bit LSB Encoding:** Embeds payloads into blue and alpha channels with lossless `PNG` export.
- **Compression + Optional Encryption:** Compresses text with `zlib` and optionally encrypts using `PBKDF2-HMAC-SHA256` (200,000 iterations) + `Fernet`.
- **Smooth Desktop Workflow:** Drag-and-drop image loading, live capacity/byte counter, background worker threads, and clipboard copy.
- **Customizable UI:** Includes `Dark`, `Light`, and `Blue` themes, live font/size settings saved to `steg_settings.json`, and a built-in Linux ↔ Windows command cheatsheet.

---

## Quick Start

```bash
pip install PyQt5 Pillow numpy cryptography
python Invisibleink.py