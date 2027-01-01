# Sibna — P-A Final Review (المراجعة النهائية للمرحلة A)

> الفرع: `phase-a-foundation` (لا دفع مباشر إلى `main`).
> النطاق: التحقق من النقاط الست المطلوبة قبل قبول P-A والانتقال إلى P-B،
> مع إصلاحات فعلية حيث وُجد خلل، دون أي تغيير في Wire Format.

## 1) Rust Ports — المستخدم فعلياً داخل SecureContext؟

**الجواب الصريح: لا شيء منها مستهلَك داخل `SecureContext` بعد.** الجدول
المدقق (المُحدَّث الآن أيضاً في رأس `core/src/ports.rs`):

| الـ Trait | التنفيذ | مستهلَك داخل SecureContext؟ | مستهلَك خارجياً/اختبارات |
|---|---|---|---|
| `IdentityProvider` | `impl for SecureContext` + توقيع Ed25519 حقيقي | لا — `SecureContext` نفسه لا يستدعيه داخلياً | نعم: `core/tests/ports_tests.rs` عبر trait object |
| `SessionStore` | `InMemoryStores` | لا — الجلسات الداخلية تبقى DashMap خرسانية | اختبارات فقط |
| `PreKeyStore` | `InMemoryStores` | لا | اختبارات فقط |
| `RandomSource` | `SystemRandom` | لا — المسارات تستعمل `SecureRandom` مباشرة | اختبارات فقط |
| `Clock` | `SystemClock`/`FixedClock` | لا — الطوابع من `SystemTime` مباشرة | اختبارات فقط |
| `Transport` | `LoopbackTransport` | لا — `RelayClient` (async) لا ينفّذه عمداً | اختبارات فقط؛ `SecureTransport` alias توافق |

الإصلاح في هذه المراجعة: توثيق الحالة بدقة في رأس الوحدة (كان يوحي
بوصلٍ جزئي)، وإضافة `ports_tests` إلى قائمة CI الصريحة (كانت غائبة —
انظر §5). التوصيل الداخلي الكامل يتبع حاجة ملموسة (HSM Signer) كما في
التصميم، ولا يُدّعى اليوم.

## 2) Python Facade — قدرات v3 القابلة للدعم فعلياً (دون تغيير Wire)

| القدرة | الحالة بعد المراجعة | الدليل |
|---|---|---|
| PQ (ML-KEM-768 hybrid) | **مدعوم facade↔facade** (`use_pq=True` للطرفين): الـ ciphertext يُحمل في بادئة `SIBNAFAC1` داخل حمولة أول رسالة؛ غياب مفتاح PQ الطرف المقابل أو الـ ct يفشل مغلقاً (منع downgrade على هذه الطبقة) | `sibna/facade.py`، اختبارات `TestFacadePQ` (roundtrip + downgrade) |
| OPK | **مدعوم**: تجمع حتمي من الـ seed (10 افتراضياً)، bundle لكل OPK، والـ responder يجرّب المرشحات حتى المصادقة الناجحة. قيد موثّق: بعد استنفاد التجمع وإعادة `create` تُعاد نفس الـ OPKs (إضعاف one-time) — سياسة التجديد من مهام v4 | `TestFacadeMessaging.test_opk_pool_published` + المسار الحيّ |
| إدارة Prekeys | SPK حتمي من الـ seed (إعادة `create` بنفس الـ seed تستعيد نفس SPK — أول رسالة معلّقة لمفتاح منشور تبقى قابلة للفك) | `facade.py::_derive_keypair` |
| Bundles | كل push للنشر ينشر التجمع كاملاً عبر `BundleDirectory` | `Sibna.create` |

ما لا تدعمه الـ Facade في v3 (موثّق في docstring الوحدة): PQ مع أقران
غير-Facade (بادئة الـ framing)، وPadding/Cover (F3)، وOPK replenishment
ذكي. الـ Wire ratchet/envelope لم يتغير أي بايت منه.

## 3) تصدير DH Private Scalar — البوابة والاختبارات

- `Session.export_state(include_private_dh=...)`: الافتراضي **بدون** scalar
  (كما كان)، والـ opt-in صريح.
- الـ Facade لا تحفظ الـ scalar (ولا سر ML-KEM) إلا إذا أعلن المخزن
  `is_encrypted = True` أو كان مخزن الذاكرة RAM-only المدمج
  (`Sibna._secrets_allowed`) — `sibna/protocols.py` يفرض إعلان الخاصية،
  و`InMemorySessionStore.is_encrypted = False` صادقاً.
- اختبارات التسريب (`tests/test_facade.py`):
  - مخزن غير مشفّر: الحالات المخزّنة **لا تحتوي** `dh_local_private` إطلاقاً.
  - مخزن مشفّر: البايتات الخام **لا تحتوي** الاسم ولا الـ scalar بنصّه،
    والمحتوى بعد فك التشفير يحتويه والاستمرارية تعمل بعد إعادة الإنشاء.
  - التصدير الافتراضي مقابل opt-in على مستوى `Session` مباشرة.

## 4) Source-Parity CI (ADR-001)

**كان غائباً بالكامل** (لا سكربت ولا job ولا manifest، ومستودع `libsa`
غير قابل للوصول من بيئة العمل). الإصلاح المنفّذ في هذا الفرع:

- `scripts/check_sdk_parity.py`: manifest حتمي SHA-256 (بتطبيع CRLF→LF)
  لوضعي `--write`/`--check [ROOT]`.
- `sdks/python/PARITY_MANIFEST.json`: مولّد ومتحقق (`19 files OK`).
- Job جديد `sdk-parity` في `.github/workflows/ci.yml` يفشل عند أي drift.

**ما لا يمكن إغلاقه من هنا:** جهة `libsa` (إضافة نفس الـ check هناك
مقابل الـ manifest المرافق للإصدار) — إجراء مطلوب على ذلك المستودع،
موثّق هنا ولا يُدّعى أنه منفّذ.

## 5) اختبارات Interop في CI

- موجودة أصلاً: job ‏`sdk-interop` يشغّل `run_interop.sh/.ps1` كاملاً
  (خطوات 1–8) على Linux/macOS/Windows — أي أن اختبارات الـ runtime
  fixtures (المعزولة بـ `#[ignore]` في P-A) تُشغَّل فعلاً في CI عبر
  الـ runner لا يدوياً فقط، بعد أن حدّث الـ runner ليمرّر `--ignored`.
- **خلل كان موجوداً وأُصلح:** `ports_tests` لم تكن مدرجة في قائمة
  الـ CI الصريحة لاختبارات الـ core — أُضيفت إلى سطر التشغيل في `ci.yml`.

## 6) الملفات والتغييرات الفعلية لهذه المراجعة

| الملف | التغيير |
|---|---|
| `core/src/ports.rs` | جدول حالة توصيل صريح (لا تغيير سلوك) |
| `.github/workflows/ci.yml` | إضافة `ports_tests` + job ‏`sdk-parity` |
| `scripts/check_sdk_parity.py` | جديد: manifest/check للـ Source-Parity |
| `sdks/python/PARITY_MANIFEST.json` | جديد: manifest مولّد (19 ملفاً) |
| `sdks/python/sibna/facade.py` | إعادة بناء: SPK/OPK حتميان، PQ فعلي، بوابة أسرار |
| `sdks/python/sibna/protocols.py` | توثيق/فرض إعلان `is_encrypted` في `SessionStore` |
| `sdks/python/sibna/adapters.py` | `InMemorySessionStore.is_encrypted = False` |
| `sdks/python/tests/test_facade.py` | مخازن اختبار مشفّرة/عادية، اختبارات PQ/OPK/تسرّب |
| `PHASE_A_REVIEW.md` | هذه الوثيقة |

**أدلة التشغيل:** facade tests ‏11/11؛ ‏Facade-over-Relay وAsync parity
حيّان ناجحان؛ Rust ports ‏5/5 (أُعيد بعد تعديل التوثيق). بقية البوابات
الكاملة أُعيد تشغيلها عند إغلاق P-B الأولي وتُوثَّق في تقريره.

**مفتوح بعد هذه المراجعة (لا يُدّعى إغلاقه):** توصيل الـ Ports داخل
`SecureContext`، تنفيذ جهة `libsa` من الـ parity، سياسة تجديد OPK،
وكل بنود ADR-005 التفصيلية (مكانها وثيقة Wire v4 التالية).
