# Desktop App

تطبيق سطح مكتب لبروتوكول Sibna Protocol v3.0.2، مبني بـ PySide6،
بثيم Material 3 المظلم (أزرار وأيقونات SVG احترافية، بدون إيموجي)،
ويعتمد كاملًا على الـ Python SDK الرسمي (`sdks/python/sibna`).

## البنية

```
desktop_app/
├── pyproject.toml           # اعتمادات (PySide6 + sibna SDK المحلي)
├── make_icons.py            # توليد أيقونات SVG في assets/
├── assets/                  # أيقونات SVG احترافية (app/key/group/login/send)
└── sibna_desktop/
    ├── __init__.py
    ├── main_window.py       # واجهة Material 3 (PySide6): لوحتا Alice/Bob
    ├── protocol_adapter.py  # محوّل يعتمد على الـ SDK (هويات، حزم، X3DH، رسائل)
    └── theme.py             # ثيم Material 3 المظلم (أزرق داكن)
```

## التشغيل

من جذر المشروع (المجلد الرئيسي للريبو)، ثبّت الـ SDK المحلي أولًا
(حزمة `sibna` غير منشورة على PyPI بعد)، ثم شغّل التطبيق:

```bash
pip install PySide6
pip install -e sdks/python
PYTHONPATH=desktop_app python -m sibna_desktop.main_window
```

على Windows (PowerShell):

```powershell
$env:PYTHONPATH = "desktop_app"
python -m sibna_desktop.main_window
```

## سير العمل داخل التطبيق

1. **Create Identity Keys** في لوحة كل مشارك (Alice ثم Bob).
2. **Send Bundle to …** من كل طرف — تبادل حزم PreKey موقعة بالكامل.
3. **Establish Session with …** — مصافحة X3DH مع تثبيت هوية الطرف الآخر
   (`expected_identity_key`)، ثم تبادل رسائل Double-Ratchet مشفرة.
   لا تظهر الرسالة في المحادثة إلا بعد أن يفكّها الطرف الآخر بنجاح.

## ملاحظات وحدود صريحة

- الهويات هنا **حتمية للعرض فقط** (مشتقة من `SHA256(name)`) —
  لا تستخدمها في إنتاج حقيقي؛ الـ adapter مصمم لقبول هويات حقيقية.
- الاتصال حاليًا **داخل العملية** (Alice/Bob في نفس الشاشة عبر الـ SDK)،
  ولا يتصل بخادم Relay حقيقي بعد؛ ربط الخادم (HTTP/WS من `sibna.client`)
  هو الخطوة التالية المخططة.
- لا يوجد حفظ دائم (persistence) للجلسات في هذه النسخة — إغلاق النافذة
  ينهي الجلسات (الـ SDK يدعم `SecureStorage` لربطها لاحقًا).
