# Sibna — تقرير تدقيق المرحلة صفر (Phase 0 Audit Report)

> **النطاق:** تدقيق البروتوكول (Rust Core + Relay Server + المواصفة) وPython SDK
> كما هو موجود فعلياً في الكود. **لم يتم تعديل أي كود** في هذه المرحلة.
> **الأساس المدقَّق:** `main` @ `6d561b2` (اللقطة المجمّدة للتدقيق
> `audit-candidate-2027-01-01` @ `5d4a735` + commit توثيقي واحد).
>
> **قيد منهجي:** مستودع `libsa` المنفصل تعذّر الوصول إليه من بيئة التدقيق
> (لا اتصال بـ GitHub). تم تدقيق نسخة الـ SDK الموجودة داخل هذا المستودع
> (`sdks/python/`) وهي — حسب `README.md` — الـ SDK الرسمية الوحيدة. يجب
> تدقيق `libsa` منفصلاً أو تزويد مسار نسخة محلية قبل المرحلة الأولى،
> لأن وجود مصدرَي حقيقة للحزمة نفسها خطر انحراف موثّق في §13 أدناه.

---

## 1) الوضع الحالي للبروتوكول

### 1.1 المكونات (أحجام فعلية، أسطر)

| المكوّن | المسار | الحالة الفعلية |
|---|---|---|
| X3DH + HKDF/BLAKE3 transcript | `core/src/handshake/x3dh.rs` (647) | منفّذ، تحقق كامل من التوقيعات قبل DH |
| Hybrid PQ (ML-KEM-768) | `core/src/handshake/x3dh.rs` (`#[cfg(feature="pqc")]`، افتراضي ON) | منفّذ في Rust؛ في Python **opt-in** (`use_pq=False` افتراضياً، `x3dh.py:413`) |
| Double Ratchet | `core/src/ratchet/{session,state,chain,mod}.rs` (~1590) | منفّذ؛ skipped-keys ≤2000 single-use (§3.4) |
| Encrypted headers (v3.1) | `core/src/ratchet/mod.rs:104-231` | موجود Rust-only، **opt-in وافتراضياً معطّل** (`enable_header_encryption=false`, `lib.rs:221`) |
| Sender-Key groups | `core/src/group/mod.rs` (1180) | منفّذ، توقيع إلزامي، wire v2 موحّد مع Python؛ **لا skipped-key cache** (انحراف موثّق §6.3) |
| Relay client (WS/REST + SOCKS) | `core/src/transport/relay.rs` (260، خلف feature `p2p`) | منفّذ |
| `SecureTransport` trait | `core/src/transport/mod.rs:18` | **معرّف وغير مستعمَل في أي مكان** (بحث في المستودع كله: تعريف واحد فقط) |
| P2P (mDNS/NAT/STUN/TCP framing) | `core/src/p2p/*` (~2200) | منفّذ خلف `p2p`، wire موحّد v3.0.2 (§6.4) |
| Cover traffic | `core/src/manager.rs:393`، `lib.rs:676` | منفّذ Rust (Poisson، dummy عبر ratchet)؛ انظر تناقض Python في §6-F3 |
| Padding | `core/src/crypto/padding.rs` (250) | Primitive منفّذ؛ مطبّق في `SecureContext::encrypt_message` (`lib.rs:708`) |
| Storage + anti-rollback | `core/src/storage.rs` (453) | منفّذ: manifest+HMAC+counter+`ExternalAnchor` trait (الـ trait الوحيد المستعمَل فعلياً) |
| FFI (C ABI) | `core/src/ffi/mod.rs` (1328 سطر، 22 تصديراً) | كود موجود خلف feature `ffi` |
| WASM | `core/src/wasm.rs` (266) | 10 دوال `wasm_bindgen` (create/identity/handshake/encrypt/decrypt…) |
| IoT helpers | `core/src/iot.rs` (393) | دوال مساعدة فقط: topics لـ MQTT، LZ4، إطار serial+CRC16 — **لا عملاء MQTT/CoAP/UDP** |
| WebRTC signaling types | `core/src/media/mod.rs` (51) | أنواع بيانات + bincode فقط، لا محرك WebRTC |
| Rate limiting | `core/src/rate_limit.rs` (551) | منفّذ |

### 1.2 الخادم (Relay) — `server/src/{main,ws,auth,db}.rs`

Endpoints فعلية (`main.rs:253-309`): `POST /v1/auth/challenge|prove`،
`POST /v1/prekeys/upload`، `GET|DELETE /v1/prekeys/:user_id`،
`POST|GET /v1/storage/anchor`، `POST /v1/storage/device-link`،
`POST /v1/messages/send`، `GET /v1/messages/inbox`، `WS /ws`، `GET /health`.

- Auth: Ed25519 challenge-response مفرّق النطاق + HMAC-only storage +
  JWT HS256 (§5 من المواصفة). `SIBNA_JWT_SECRET` fail-closed ≥32 بايت.
- Offline queue: redb بصلاحية 7 أيام (`ws.rs:421`)، مفتاح `queue:{recipient}:{msg}`.
- Dedup: بعد التحقق من التوقيع، بمفتاح `dedup:{sender}:{recipient}:{msg}`،
  48 ساعة (`ws.rs:352-386`).
- **الخادم لا يعالج `is_dummy` إطلاقاً** (بحث `server/src`: صفر نتائج) —
  الـ dummy عند Python يمرّ كرسالة عادية فارغة الحمولة إلى متلقٍّ عشوائي.

## 2) الوضع الحالي لـ Python SDK — `sdks/python/sibna/`

| الوحدة | الحالة |
|---|---|
| `x3dh.py` (632) | كامل؛ PQ ‏`use_pq=False` افتراضياً (`:413`) و`require_pq=False` افتراضياً (`:543`) |
| `ratchet.py` (395) | plaintext header فقط؛ لا encrypted-header |
| `session.py` (274) | `Session.encrypt/decrypt(bytes)` — **لا padding** (بحث `pad_message` في الملف: صفر) |
| `group.py` (594) | كامل + skipped-key cache (Rust يفتقدها)؛ `MAX_GROUP_SIZE=256` مقابل 1000 في Rust |
| `envelope.py` (142) | signed envelope (recipient/sender/message/payload موقّعة) |
| `client.py` (648) | انظر §2.1 — **لا واجهة موحّدة** |
| `p2p.py` (733) | handshake كامل موحّد §6.4 |
| `storage.py` (379) | JSON + Argon2id (`argon2-cffi` إلزامي فعلياً) + anchor |
| `padding.py` (109) | موجود كوحدة مستقلة لكن **غير مربوط بـ `Session`** |
| `safety_number.py`, `crypto.py`, `errors.py`, `constants.py` | منفّذة |

### 2.1 فجوة الـ API الأهم (مقابل رؤية §5)

1. **لا توجد واجهة `Sibna` موحّدة** — بحث `^class Sibna:` = صفر. الموجود:
   `Session` (تشفير منخفض المستوى) + `SibnaClient`/`AsyncSibnaClient` (نقل)،
   والمطور يربطهما يدوياً (انظر `tests/test_integration_full_flow.py`:
   جلب prekeys + X3DH + encrypt + send كلٌّ بخطوات منفصلة، `:271-346`).
2. **العميل لا يشّفّر عنك:** `send_message(recipient_id, payload_hex)` يستقبل
   ciphertext جاهزاً (`client.py:291-309`) — لا session management داخلي.
3. **تكافؤ sync/async ناقص في الاتجاهين:** الـ Async يفتقد
   `upload_prekey/fetch_prekeys/fetch_inbox/health` (يستقبل عبر WS callback
   فقط)؛ والـ Sync ليس لديه WS أصلاً (polling عبر `fetch_inbox`).
4. **لا Adapters ولا Plugins ولا transports بديلة:** بحث `mqtt|coap|plugin|PKCS#11|HSM|negotiat`
   في `sdks/python/sibna` = صفر نتائج. النقل الوحيد: relay HTTP/WS + P2P TCP.
5. **لا outbox/retry/receipts:** الإرسال fire-once؛ لا طابور محلي دائم،
   لا إيصالات تسليم/قراءة (بحث `receipt` في الـ SDK: لا شيء وظيفي).
6. الاعتماديات (`pyproject.toml:29-36`): `cryptography, blake3, pqcrypto,
   requests, aiohttp, argon2-cffi` — كلها صيانة-نشطة، لا اعتماديات ذاتية.
   `requires-python>=3.9`، typed (`py.typed`)، mypy/black في dev.

## 3) الميزات المشتركة (Protocol ↔ SDK) — Feature Parity Matrix الأولية

الحالات بمعنى الرؤية §8. "Interop" = مختبر عبر الطرفين فعلياً.

| الميزة | المواصفة/Rust | Python SDK | Interop | الحالة |
|---|---|---|---|---|
| X3DH (+تحقق bundle كامل) | Implemented | Implemented | Passed (vectors) | **Interoperable** |
| Hybrid PQ ML-KEM-768 | Implemented (default ON) | Implemented (**opt-in**) | Passed (`test_pq_kem_interop`) | Implemented — *سياسة تفاوض مختلفة، انظر F2* |
| Double Ratchet (plaintext header) | Implemented | Implemented | Passed | **Interoperable** |
| Encrypted headers | Implemented (Rust, opt-in) | **غائب** | — | Implemented (طرف واحد) |
| Padding | Implemented (مطبّق في SecureContext) | وحدة موجودة، **غير مربوطة بالجلسة** | جزئي | Designed — *ادعاء "Implemented" في أي وثيقة مبالغ* |
| Cover traffic | Implemented (ratchet dummy) | شكلي: payload فارغ مميَّز (F3) | Rust E2E فقط | Partial — *يُعاد تصنيفه* |
| Sender-key groups | Implemented (بدون skipped cache) | Implemented (مع cache) | Passed (vectors v2) | Interoperable مع انحراف سلوكي موثّق |
| Signed envelope + JWT binding | Implemented (server) | Implemented | Passed (live server) | **Interoperable** |
| Sealed Sender / Sender Privacy | **ادعاء فقط** (F1) | **ادعاء فقط** | — | **غير موجود — Planned بتصميم جديد (Wire vNext)** |
| Recipient privacy / routing tokens | غائب | غائب | — | Planned |
| P2P handshake (mDNS/TCP) | Implemented | Implemented | Passed (§6.4) | **Interoperable** |
| Storage + anti-rollback + server anchor | Implemented | Implemented | Passed (HTTP anchor tests) | **Interoperable** |
| SPK rotation تلقائي | **جزئي**: upload في مهمة الخلفية no-op، `replenish_onetime_prekeys` بلا مستدعين (§3.7) | يدوي | — | Partial |
| Session restore (DH scalar) | Rust: إعادة تهيئة طازجة عند التحميل | Python: **يجب re-handshake** عند خطوة DH (§3.5) | — | انحراف موثّق، يُعالج في تصميم الـ store |
| Multi-device (SESAME-like) | device-link + anchor فقط؛ 3 اختبارات linking (`tests/multi_device_tests.rs`) | device link عبر anchor API | جزئي | Partial (ليست مزامنة جلسات) |
| Fragmentation / DTN | غائب (بحث `fragment`: صفر وظيفي) | غائب | — | Planned |
| Delivery receipts / retry outbox | غائب (الخادم: queue+dedup فقط) | غائب | — | Planned |
| Transport adapters (MQTT/CoAP/UDP/Serial) | helpers في `iot.rs` فقط | غائب | — | Planned |
| Plugins / Policy / Audit hooks | غائب (لا trait، لا callback) | غائب | — | Planned |
| Version/capability negotiation | static `MIN_COMPATIBLE_VERSION=9` فقط؛ لا negotiation | ثابت | — | Partial |
| FFI / WASM | موجود (غير SDK رسمي حسب قرار المستخدم) | — | — | Implemented كسطح ثانوي |

## 4) موجود في البروتوكول وغير مدعوم في SDK

1. Encrypted headers (Rust كامل، Python صفر).
2. Cover traffic الحقيقي المرتبط بالجلسة (Rust عبر ratchet) — بديل Python الشكلي مميَّز.
3. Padding داخل مسار الجلسة الافتراضي.
4. SOCKS5 proxy في مسار Rust relay/P2P.
5. `HybridRouter` (اختيار relay/P2P + rotation loop) في Rust — لا مقابل Python.
6. FFI/WASM (قرار المستخدم: Python هي الرسمية — يُبقى كسطح غير رسمي، §12-الاعتراض ب).

## 5) موجود في SDK وغير متوافق مع البروتوكول

1. **Cover dummy الـ Python** (`client.py:322-341, 636-692`): حمولة فارغة `""`
   و`is_dummy:true` مرئي في JSON — مميَّزاً فوراً عن رسالة ratchet حقيقية
   (≈108+ بايت)، والتأخير `random.uniform(5,30)` لا Poisson. يخالف §3.6
   ("indistinguishable") ويخالف نصّ المواصفة نفسه ("Python SDK does not
   implement cover traffic generation", SPEC:137) — أي المواصفة والكود
   متخلفان كلٌّ عن الآخر هنا.
2. **تكافؤ sync/async** (§2.1-3): قدرات في أحدهما دون الآخر دون توثيق.
3. حدّ المجموعة 256 (Python) مقابل 1000 (Rust) — رسائل مقبولة عند Python
   قد تُرفض عند Rust والعكس في فترات التدوير.
4. خسارة جلسة Python المستعادة عند خطوة DH (§3.5) — سلوك غير متطابق مع Rust.

## 6) التناقضات الأمنية والادعاءات (نتائج التدقيق F1…)

- **F1 [عالية-وثائق] ادعاء Sealed Sender كاذب في موضعين:**
  `server/src/main.rs:20` ("Sealed Sender (server never sees sender)") و
  `core/src/metadata.rs:69` ("hidden from server"). الواقع: الخادم يرفض أي
  envelope يكون `sender_id ≠ JWT subject` (`ws.rs:255`, `main.rs:894`)،
  والتوجيه بمفتاح `recipient_id` الصريح (`ws.rs:399,420`). التسمية
  `SealedEnvelope` في الخادم تعني "موقّع" فقط. *يجب إصلاح الادعاءات فوراً،
  حتى قبل تنفيذ الميزة.*
- **F2 [متوسطة-أمن] تفاوض PQ غير متماثل:** Rust يفرض hybrid افتراضياً
  (`default = ["std","pqc","argon2"]`)، بينما Python:
  `use_pq=False, require_pq=False` افتراضياً → initiator يختار الصمت عن PQ
  افتراضياً، ولا حماية من downgrade ما لم يفعّل الطرف الآخر `require_pq`.
  ادعاء "quantum resistance" في أي وثيقة يجب أن يكون مشروطاً بالتفاوض الفعلي.
- **F3 [متوسطة-خصوصية] Cover traffic الـ Python مميَّز** (§5-1):
  dummy فارغ الحمولة أسهل تمييزاً من الرسائل الحقيقية؛ وجوده قد يعطي شعوراً
  كاذباً بالأمان. إما تنفيذ حقيقي (ratchet-bound dummy بالحجم نفسه) أو إزالة
  الادعاء وتصنيفه Planned.
- **F4 [منخفضة-وثائق] §2.4 AD محجوز غير منفّذ** في الطرفين (SPEC:71) مع
  تحذير صريح في المواصفة نفسها — سليم كتوثيق، ممنوع الادعاء به.
- **F5 [متوسطة-تشغيل] تدوير SPK/OPK غير مكتمل (§3.7):** رفع الـ bundle في
  مهمة التدوير الخلفية no-op، و`replenish_onetime_prekeys` بلا مستدعين؛
  نفاد OPKs يُنزل الجلسات إلى last-resort bundle بهدوء. يحتاج تصميم مسؤولية
  واضح (SDK يجدّد تلقائياً أو يصرخ).
- **F6 [متوسطة-API] واجهة Rust خطرة الاستعمال:** `perform_handshake`
  بثمانية بارامترات و`peer_onetime_prekey` يُعاد توظيفه لحمل الـ ephemeral
  في مسار الـ responder (`lib.rs:499-503,634-652` — موثّق لكنه فخّ تكاملي).
  هذا أول ما يجب أن يختفي خلف Traits/structs في المرحلة الأولى.
- **F8 [متوسطة-اختبارات] `cargo test --workspace` يفشل خارج الصندوق:**
  `core/tests/test_python_group_interop.rs:28` يpanic إذا غابت
  `sibna_py_group.json` المؤقتة — توليدها خطوة Python منفصلة
  (`run_interop.ps1` خطوات 5←6←7؛ وPython المقابل معلَّم `interop`
  ومستبعد افتراضياً في `pyproject.toml:71`). الـ CI يتجنّب ذلك بقائمة
  binaries منتقاة صراحة (`.github/workflows/ci.yml:80,83`) فلا يظهر
  `test_python_interop.rs`/`test_python_group_interop.rs` فيها إطلاقاً —
  لكن أي مراجع خارجي يشغّل الأمر الطبيعي يرى فشلاً أحمر. الإصلاح:
  `#[ignore]` افتراضياً + تفعيل صريح من الـ runner، أو fixture مدمج
  committed (كما فعلتم مع `group_interop_vectors.json`).
- **F7 [منخفضة] أرقام HANDOFF.md قديمة** (156/163/81) مقابل المقاس اليوم
  (§9) — انحراف توثيق لا كود، لكنه يكسر ثقة أي مقارن. يُحدَّث أو يُحذف
  الرقم منه ويُستبدل بأمر تشغيل.
- **سليم وموثّق جيداً (لا تغيير):** fail-closed في JWT secret؛ dedup بعد
  التحقق؛ منع سالب في group decrypt transactional؛ رفض low-order DH؛
  منع rollback بالتخزين.

## 7) الخصوصية وإخفاء المرسل/المستقبِل — الواقع الرياضي الحالي

| المراقب | يعرف المرسل؟ | يعرف المستقبِل؟ | يعرف المحتوى؟ |
|---|---|---|---|
| Relay (خادم Sibna) | **نعم** (JWT sub = sender_id) | **نعم** (مفتاح توجيه + queue key) | لا |
| مراقب شبكة (بدون Tor) | IP + هوية الـ relay؛ الزمن والحجم دائماً | عبر الـ relay إن راقبه | لا |
| مراقب على الهيدر الصريح | يربط `dh_public`+counters لطرفين عبر الزمن | — | لا |

- إخفاء المستقبِل عن الخادم **لا يتحقق بتشفير اسمه**: الخادم يحتاج صندوق
  بريد للتوجيه والتخزين المؤقت. الحلّ الهندسي الواقعي (Signal's sealed
  sender وشبكات مماثلة): mailbox tokens دوّارة قصيرة العمر مشتقة بـ HMAC
  بمفتاح يعرفه المستقبِل فقط + مرسل مخفي داخل ciphertext موجّه للمستقبِل +
  شهادة خادم قصيرة العمر للتحقق دون كشف هوية. الخادم سيبقى يعرف *token
  التسليم والتوقيت وفئة الحجم* — يجب أن تقول المواصفة ذلك صراحة.
- إخفاء العلاقة عن **مراقب عالمي سلبي** يتطلب cover traffic حقيقياً
  بمعدل ثابت + padding إجباري + خلط/تأخير — كلفته عرض نطاق وبطارية عالية،
  ويجب أن يكون **profile اختيارياً** لا افتراضياً صامتاً.
- تور/SOCKS يُخفي IP عن الـ relay فقط، لا الهوية ولا العلاقة.

## 8) فجوات النقل والاتصال دون اتصال

- **النقل الموجود فعلياً:** HTTP REST + WebSocket (relay)، TCP+framing (P2P،
  mDNS للاكتشاف المحلي). ما عداه أسماء مساعدة: `iot.rs` يبني topics وحزم
  strings — لا يوجد عميل MQTT/CoAP/UDP/CAN/Serial في أي لغة.
- **عزل النقل:** على مستوى `Session.encrypt(bytes)` العزل موجود واقعياً؛
  على مستوى التخزين/الهوية/الـ prekeys لا يوجد — كلٌّ مربوط بخادم Sibna
  وبالتنسيقات الحالية. الـ trait المصمّم لذلك (`SecureTransport`) ميت.
- **دون اتصال:** الخادم يخزّن 7 أيام مع dedup — جيد. لكن: لا outbox محلي
  في SDK (فشل الشبكة وقت الإرسال = ضياع عند المطوّر)، لا retry بتراجع،
  لا receipts، لا fragmentation لرسائل > حدّ الرابط، لا reassembly.
  جلسة مستعادة في Python قد تحتاج re-handshake (§3.5) — قاتل لسيناريو
  DTN/أجهزة تنام وتستيقظ، ويجب تصميم استمرارية الجلسة قبل أي ادعاء DTN.
- **Versioning:** ثوابت ساكنة (wire 10، min 9) + فحص اتساق إصدارات في CI
  (`scripts/version_check.py` — يعمل ✅). لا capability negotiation،
  لا extension fields في الـ wire — أي ميزة جديدة اليوم تكسر التوافق.

## 9) أدلة الاختبارات (مشغّلة في هذه الجلسة، لا منقولة)

| الأمر | النتيجة |
|---|---|
| `python -m pytest sdks/python/tests` (JUnit) | **100 tests, 0 failures, 1 skipped, exit 0** (≈12s) |
| `cargo test --workspace --lib` | **175 passed, 0 failed** (core) + server lib 0 tests، exit 0 |
| `cargo test --workspace` (الكامل) | **FAILED (exit 101) — انظر F8**: كل ما عدا اختباراً واحداً مرتباً (`test_rust_decrypts_python_group_fixture`: الـ fixture `sibna_py_group.json` غير مولّد — يتطلب خطوة Python قبل Rust كما في `run_interop.ps1:93-105`) نجح: 175 lib + 4 + 1 + 1 + 14 + 15 + 12 + 1 ignored. بعد توقف cargo عند الفشل الأول، أُعيد تشغيل `sibna-tests`+`sibna-server` منفصلين: **61 passed, 0 failed, 1 ignored, exit 0** (منها server-aggressive ‏7). ثم نُفّذ تسلسل الـ interop بالترتيب الصحيح (`run_interop.ps1` خطوات 5←6←7): Python يولّد الـ fixture ✅ → Rust يفكّه ويكتب مقابله **2 passed** ✅ → Python يفكّ fixture الـ Rust ✅. أي: الفشل الوحيد هو ترتيب/عزل (F8)، لا كسر توافق.
| `python scripts/version_check.py` | passed (3.0.2 / wire 10 متسقة) |
| جرد CI | `.github/workflows/ci.yml`: fmt/clippy/unit/integration/proptest/MSRV/Python+interop (Linux/Win/macOS)/cargo-deny/audit/server/offensive/fuzz/Kani/MIRI + `codeql.yml` + `release.yml` |

ملاحظة حدّية: `pyproject.toml:71` يستبعد افتراضياً اختبارات بعلامة
`interop` (تتطلب runner مخصصاً) — 100 أعلاه هي الافتراضية؛ اختبارات
الـ interop الفعلية تعمل عبر `run_interop.ps1/sh` في CI، ويجب إعادة
تشغيلها عند كل تغيير wire (موجود أصلاً كقاعدة — يُحفظ).

## 10) تصميم المحوّلات والإضافات (المقترح — بلا كود بعد)

المبدأ: **البروتوكول يعرّف الصيغ والدلالات؛ الـ SDK يوفّر الواجهات؛
المحوّل يترجم بين وسائط عالمِك ووسائط Sibna.** لا محوّل لـ "ميزة بروتوكولية"
وهمية (مثال: محوّل MQTT لا يضيف تشفيراً — يضيف نقلاً تحت envelope قائم).

Interfaces مقترحة في Python SDK (بروتوكولات `typing.Protocol`، لا أسماء إلزامية):
`Transport` (send/recv bytes + connect/close)، `IdentityProvider`،
`KeyStore/SessionStore` (واجهات التخزين التي تنقص اليوم)،
`AuthenticationProvider`، `Clock`، `RandomSource`،
`PolicyProvider` (صلاحيات/سماح — طبقة تطبيق لا تشفير)،
`AuditProvider` (hook عند الأطراف فقط: حدثان وقّعا عند المرسل/المستقبِل،
لا باب خلفي للخادم — مطلب الرؤية §7G، يُنفَّذ كمبدأ تصميم لا كميزة لاحقة)،
`Plugin` (manifest: name/version/capabilities/permissions/config/deps).

حدود صارمة للـ plugins (اعتراض موثّق على الرؤية): Python داخل نفس العملية
**لا يمكنه عزل Sandbox حقيقي** لمكوّن غير موثوق. التصميم الصحيح:
plugins **موثوقة كودياً** لكن مقيّدة الصلاحيات تصريحياً (capability
manifest يُفحص عند التحميل، واجهات ضيقة لا تصل للمواد السرية الخام،
تعطيل/إزالة نظيف). لا تدّعِ عزلاً لا يملكه CPython.

## 11) التصميم المستقبلي الموحّد (Wire vNext — قرارات مطلوبة قبل أي كود)

1. **Envelope v2:** حذف `sender_id` الصريح من سطح الخادم؛ نوعا رسالة:
   sealed (مرسل مشفّر للمستقبِل + شهادة) وmailbox token دوّار للتوجيه؛
   التوقيع ينتقل إلى شهادة قصيرة العمر + توقيع داخلي عند الحاجة
   (1:1 ratchet لا يوفّر non-repudiation بتصميمه — الـ provenance لـ AI
   tool-calls والبنوك يحتاج رسائل داخلية موقّعة **كإضافة اختيارية**، §12-E).
2. **Header encryption إلزامياً** في اللغتين (إلغاء انحراف Rust-only).
3. **Padding إجباري كـ profile** في مسار الجلسة (إلغاء انفصال `padding.py`).
4. **Fragmentation envelope** (id + index + total + hash) فوق أي transport —
   طبقة SDK/بروتوكول خفيفة تُمكّن DTN/LoRa دون لمس الـ ratchet.
5. **Capability negotiation** داخل الـ prekey bundle (إصدارات/ميزات مدعومة،
   PQ إلزام/اختياري) بدل الثوابت الساكنة؛ وسياسة deprecation موثّقة.
6. **استمرارية جلسة** عبر إعادة التشغيل دون re-handshake (إصلاح §3.5
   تصميمياً: حفظ معمّى لحالة DH مقيّدة أو إعادة اشتقاق آمنة موثّقة).
7. **SDK facade:** `Sibna.create(identity, transport=..., store=...)`
   كـ async context manager يدير identity/prekeys/sessions/outbox/retry
   داخلياً، ويُبقي الواجهات المنخفضة (`Session`) للمتقدمين. الـ example في
   الرؤية §5 يصبح حقيقة لا تصوّراً.
8. **صلاحيات AI كطبقة policy** فوق القناة الموثّقة (هوية وكيل + provenance
   موقّعة اختيارياً)، لا كتشفير جديد: Sibna يضمن *من قال ماذا لمن بسلامة*؛
   قرار السماح بالفعل من سياسة التطبيق/plugin سياسة.

## 12) اعترضات صريحة على الرؤية (حسب §14: لا توافق تلقائي)

- **(أ) "مجالات كثيرة دفعة واحدة" (§7):** ترتيب التنفيذ يجب أن يكون
  IoT/MQTT → DTN → AI-agents (Python-native) أولاً؛ البنوك والبلوكشين
  **تكاملات طرفية متأخرة** بمكوّنات خارجية (HSM/PKCS#11 عبر Signer trait،
  قناة off-chain فقط) — لا تُبنى قدرات امتثال داخل النواة.
- **(ب) Python-only (§1-8):** قرار محترَم ومنفَّذ، لكن كلفته صريحة:
  لا وصول لأغلب مستخدمي الجوال (Kotlin/Swift) — Signal يفوز هنا بنيوياً.
  التخفيف المشروع دون كسر القرار: إبقاء FFI/WASM الحاليَّين **سطحاً غير
  رسمي موثّقاً** لمدمجين متقدمين، مع Python هي الرسمية الوحيدة.
- **(ج) "إخفاء المستقبِل" (§4B):** الهدف القابل للإثبات: الخادم لا يعرف
  الهوية طويلة العمر للمستقبِل ولا المرسل؛ يبقى يعرف token التسليم
  والتوقيت وفئة الحجم. ادعاء أكثر من ذلك يحتاج mixnet/PIR — خارج نطاق vNext.
- **(د) مصدرا حقيقة للـ SDK** (هذا المستودع + `libsa`): يجب اعتماد سياسة
  مصدر واحد + أتمتة نشر، وإلا سيتباعدان حتماً (انظر القيد المنهجي أعلى).

## 13) الأولويات وخطة التنفيذ (Protocol + SDK معاً)

| # | الأولوية | العمل | الطرفان | بوابة قبول |
|---|---|---|---|---|
| P0-1 | إصلاح الادعاءات | إزالة "Sealed Sender" الكاذب (`main.rs:20`, `metadata.rs:69`)، تصنيف Python cover كـ Planned، توحيد §3.6 مع الكود | وثائق+تعليقات | صفر ادعاء بلا اختبار (grep CI) |
| P0-2 | مصدر حقيقة الـ SDK | تدقيق `libsa` أو توحيده مع `sdks/python` + سياسة نشر | مستودعان | قرار موثّق في GOVERNANCE |
| P1-1 | Traits التخزين/النقل | استخراج `SessionStore/PreKeyStore/Transport/Signer` في Rust وProtocols في Python؛ قتل فخّ `perform_handshake`؛ إحياء/secure-transport أو حذفه | Core+SDK | تستبدل المدمجون التخزين دون fork |
| P1-2 | SDK facade | `Sibna` async موحّد (identity+prekeys+session+outbox+retry) فوق `Session`+`Client` الحالية؛ توحيد sync/async | SDK | المثال التصوري §5 يعمل end-to-end |
| P2-1 | Privacy (Wire vNext) | Envelope v2 (sealed sender + mailbox tokens)، header-enc إلزامي، padding بالمسار، PQ negotiation إلزامية | Spec+Core+Server+SDK | اختبارات: الخادم لا يرى طرفين؛ interop كامل |
| P2-2 | تدوير مفاتيح مكتمل | إصلاح no-op upload + OPK replenishment + سياسة نفاد صريحة | Core+SDK+Server | اختبار نفاد OPK |
| P3-1 | Reliability/DTN | Fragmentation + outbox دائم + retry + receipts (داخل الحمولة المشفرة) + استمرارية جلسة | SDK أولاً + Spec | محاكاة انقطاع/تأخير (chaos test) |
| P3-2 | MQTT adapter حقيقي | عميل MQTT فعلي فوق `Transport` (topic بلا هوية: token) + demo IoT | SDK (+Rust helpers) | Demo §12-6.2 يعاد تشغيله |
| P4 | Plugins/Policy/Audit | Capability manifest + hooks طرفية + AI-agent identity/policy مثال | SDK | Plugin لا يصل لمواد سرية (اختبار صلاحيات) |
| P5 | Demos الباقية | AI agents، خدمتان backend، alerts موثّقة (§12-6) | SDK أمثلة | كل demo: أمر إعادة تشغيل واحد |
| P6 | إصدار مستقر | تدقيق خارجي + formal analysis + وثائق EN + CODE_OF_CONDUCT/GOVERNANCE | الكل | تقرير تدقيق منشور |

**قاعدة المراحل الحاكمة (من الرؤية §14، مُعتمدة هنا):** لا انتقال لمرحلة
تالية بوجود خلل أمني/توافق أساسي مفتوح؛ وكل تغيير wire يمرّ عبر:
مواصفة ← Rust ← Server (إن لزم) ← Python ← vectors ← CI interop.

## 14) قرارات مطلوبة من صاحب المشروع قبل المرحلة الأولى

1. تأكيد سياسة مصدر حقيقة الـ SDK (هذا المستودع مقابل `libsa`) وتوفير
   نسخة `libsa` محلياً للتدقيق.
2. اعتماد Wire vNext كإصدار كاسر مخطَّط (v4) مقابل الحفاظ على wire 10
   وإضافة sealed-sender كـ extension متفاوَض عليه — يوصي التدقيق بالأول
   لأن نصف الـ envelope اليوم مصمَّم حول هوية صريحة.
3. تأكيد ترتيب المجالات (§12-أ): IoT/DTN/AI أولاً، بنوك/بلوكشين أخيراً.
4. اعتماد أن FFI/WASM يبقيان سطحاً غير رسمي موثّقاً (§12-ب).

---
*تقرير المرحلة صفر — بلا تغييرات كود. الخطوة التالية المقترحة: اعتماد
§14 ثم المرحلة الأولى (Unified Architecture Design) بنفس أسلوب الأدلة.*
