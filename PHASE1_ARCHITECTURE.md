# Sibna — Phase 1: Unified Architecture Design
## التصميم المعماري الموحّد (Protocol + Rust Core + Relay + Python SDK)

> **طبيعة هذه الوثيقة:** تصميم معماري فقط. لا تتضمّن أي تعديل كود، ولا تبدأ
> التنفيذ قبل اعتمادها (§16 بوابة المراجعة).
> **المدخلات:** `PHASE0_AUDIT_REPORT.md` (نتائج F1–F8، الفجوات، أدلة الاختبارات)
> + القرارات الأربعة المعتمدة من صاحب المشروع (أدناه).

### سجل القرارات المعتمدة (Architecture Decision Records)

| # | القرار | الأثر المعماري |
|---|---|---|
| ADR-001 | `sibna-protc/sdks/python/` هو **مصدر الحقيقة الوحيد** لكود Python SDK؛ `SibnaOfficial/libsa` مستودع تغليف/توزيع PyPI فقط مع Source-Parity CI | لا تطوير مستقل في `libsa` أبداً (§12) |
| ADR-002 | **Wire v4** إصدار رئيسي كاسر عند الضرورة؛ v3 مجمّد بتوافقه؛ لا fallback صامت؛ Downgrade Prevention؛ Version Negotiation صريحة | §6 (التصميم الكامل قبل أي تنفيذ) |
| ADR-003 | ترتيب المجالات: (1) أساس مشترك ← (2) IoT/MQTT أول إثبات ← (3) DTN ← (4) AI Agents ← (5) Drones/Robotics/Satellite ← (6) Banking/Blockchain/Enterprise لاحقاً | كل Adapter مرحلة مستقلة قابلة للاختبار (§15) |
| ADR-004 | Python هي الـ SDK الرسمية الوحيدة؛ FFI/WASM تجريبية داخلية موثّقة الحدود، لا تُطوَّر SDKs منافسة | §4.5 |
| ADR-005 | Sealed Sender + Mailbox + Blind Tokens — الاتجاه معتمد، **التفاصيل غير مجمّدة**؛ فصل Control/Data Plane؛ مصادقة Data Plane غير كاشفة للهوية وغير قابلة للربط؛ Privacy Pass كأساس للـ Blind Rate Tokens؛ دراسة Oblivious HTTP/Relay-Gateway؛ مفاتيح Sealed-Sender مخصصة متجددة بـ Forward Secrecy؛ Server-View Test شامل (خادم+DB+JWT+logs+metrics+token ops) | §6.3 تُقرأ بقيود ADR-005 أدناه؛ لا ادعاء «الخادم لا يعرف» قبل إثبات المسار الكامل |
| ADR-006 | Inner Signature = Extension اختيارية؛ أصالة الرسائل والتحقق من هوية الجلسة **إلزاميان دائماً** (ربط الهوية بالجلسة عبر الـ AD/handshake حتى دون توقيع داخلي)؛ WebRTC خارج v4 الأساسي مع حماية وتحقق مصدر إلزاميين | §6.2/§6.5 |
| ADR-007 | v3 مجمّدة: خدمة ≥12 شهراً من أول إصدار مستقر لـ v4؛ إصلاحات أمنية حرجة فقط؛ صفر ميزات؛ صفر silent fallback/تحويل تلقائي؛ كل جلسة بإصدار متفاوَض؛ EOL معلن مسبقاً | §12 |
| ADR-008 | ترتيب المراحل P-A…P-H كما في §15 | §15 |

**قيود ADR-005 على §6.3 (تُحسم في وثيقة Wire v4 التفصيلية، قبل أي تنفيذ):**
فصل Control Plane (حسابات/JWT) عن Data Plane (لا JWT هوية على مسار رسائل v4)؛
مصادقة Data Plane برموز غير قابلة للربط (Privacy Pass المنشور أساساً، لا نظام
مخترع)؛ آلية حصول المرسل على Mailbox Token دون ربطه بهوية المستقبِل؛ تدوير
الرموز ونافذة تداخل القديم ومعالجة المؤجّل وتعدد المرسلين؛ دراسة Oblivious
HTTP أو Relay/Gateway منفصل لمعلومات الاتصال؛ مفاتيح Sealed-Sender Metadata
مخصصة متجددة مع Forward Secrecy ضد تسريب مفاتيح قديمة؛ Server-View Test
يشمل الخادم والDB والاتصالات والـ JWT والـ logs والـ metrics وعمليات
الـ mailbox/token — لا الـ envelope وحده.

---

## 1) الطبقات والمسؤوليات — من يفعل ماذا؟

القاعدة الحاكمة: **البروتوكول يعرّف الصيغ والدلالات والضمانات؛ الخادم
يوجّه ويخزّن دون معرفة؛ الـ SDK تربط كل ذلك بالمطوّر؛ الـ Adapters
تترجم وسائط النقل الخارجية.** أي قدرة تُصمَّم في طبقتها الصحيحة فقط:

| الشاغل | Protocol (Spec + Rust Core) | Relay Server | Python SDK | Adapter/Plugin |
|---|---|---|---|---|
| التشفير والجلسات | تصميم وتنفيذ (X3DH+PQ, Ratchet) | — | API وشعارات افتراضية آمنة | ممنوع من المساس |
| الهوية والمفاتيح | آليات التحقق والتحديث | دليل prekeys موقّع، لا تصنيع هوية | إدارة الهوية/الأجهزة عبر Store | مزوّد هوية خارجي عبر trait |
| إخفاء المرسل | تصميم Sealed Sender (v4) | لا يستلم sender أصلاً في v4 | إنشاء/فكّ الـ sealed box | — |
| إخفاء المستقبِل | mailbox tokens (HMAC, دوّارة) | يوجّه إلى token، لا هوية | اشتقاق وتدوير الـ tokens | عنوان النقل مشتق من token |
| Headers | صيغة + تشفير إلزامي (v4) | يمرّر مجمّداً | إنشاء/قراءة/تحقق | — |
| النقل | عقد المتطلبات (frames, sizing) | REST/WS relay | `Transport` Protocol + Adapters جاهزة | MQTT/CoAP/UDP/Serial… |
| الموثوقية | دلالات (dedup, expiry, idempotency) | queue + dedup + TTL | outbox دائم، retry، receipts | جدولة حسب طبيعة الرابط |
| DTN/Fragmentation | صيغة التجزئة (v4 extension) | store-carry-forward اختياري | إعادة التجميع وإدارة الطابور | ربط الرابط المتقطع |
| الصلاحيات/AI | قناة موثّقة + provenance اختيارية | — | `PolicyProvider` hook | سياسة التطبيق/plugin |
| SOC/Audit | — (لا باب خلفي أبداً) | سجلّات تشغيل بلا محتوى/هويات | `AuditProvider` عند الأطراف فقط | تصدير أحداث موقّعة |

---

## 2) Protocol Architecture (الطبقة المفاهيمية)

```mermaid
flowchart TB
    App["التطبيق / Adapter"] --> Facade["SDK Facade"]
    Facade --> Sess["Session Layer<br/>X3DH+PQ + Double Ratchet"]
    Sess --> Frag["Fragmentation<br/>(اختياري، داخل envelope)"]
    Frag --> Seal["Sealing Layer (v4)<br/>sealed-sender + enc. headers + padding"]
    Seal --> Env["Envelope v4<br/>mailbox_token + payload + proofs"]
    Env --> Trans["Transport<br/>Relay | P2P | MQTT | UDP | Serial"]
    subgraph Crypto["طبقة خوارزميات موثّقة فقط"]
      Sess
    end
```

مبادئ غير قابلة للتفاوض:

1. **لا خوارزميات مخترعة** — X25519/Ed25519/ChaCha20-Poly1305/HKDF-SHA256/
   BLAKE3/ML-KEM-768 فقط، مع توثيق سبب كل اختيار (كما هو قائم).
2. **السرية والخصوصية شيئان مختلفان** — المحتوى، الهوية، العلاقة: ثلاث
   ضمانات منفصلة بجدول صريح في نموذج التهديد (§11)؛ لا يُدَّعى أحدها بوجود الآخر.
3. **النقل لا يغيّر التشفير** — كل transport يحمل نفس الـ envelope v4.
4. **لا توافق صامت** — كل رسالة تحمل نسختها وملفها (profile) متفاوَضاً عليه؛
   الرفض الصريح عند عدم التطابق (§6.4).

## 3) Rust Core Architecture

### 3.1 البنية الحالية (من التدقيق)

`SecureContext` (`core/src/lib.rs`) يملك KeyStore/SessionManager/GroupManager
خرسانية؛ الـ traits الوحيدة: `ExternalAnchor` (مستعمَل)، `HardwareRng`
(`iot.rs`)، `SecureTransport` (**ميت — يُحذف أو يُفعَّل**). واجهة
`perform_handshake` بثمانية بارامترات مع إعادة توظيف `peer_onetime_prekey`
حملاً للـ ephemeral (F6) هي نقطة الضغط الأولى.

### 3.2 البنية المستهدفة

```mermaid
flowchart LR
    subgraph Core["sibna-core (بلا I/O، بلا شبكة)"]
      H["handshake<br/>X3DH + PQ negotiation"]
      R["ratchet<br/>Double Ratchet + enc. headers"]
      G["group<br/>Sender Keys"]
      E["envelope v4<br/>seal/unseal + capabilities"]
      F["fragmentation"]
      H --> R --> E
      R --> G
      E --> F
    end
    subgraph Traits["Traits قابلة للحقن (الخطّاف الحقيقي)"]
      IS["IdentityStore"]
      PK["PreKeyStore"]
      SS["SessionStore"]
      SG["Signer (Ed25519)"]
      RN["RandomSource + Clock"]
      TR["Transport"]
    end
    subgraph Impl["تنفيذات قياسية (std)"]
      FS["ملفات مشفّرة (الحالي)"]
      RL["RelayClient (الحالي)"]
      AN["ExternalAnchor (الحالي)"]
    end
    Core -. "يستهلك" .-> Traits
    Impl -. "يُنفّذ" .-> Traits
```

- `SecureContext` يقبل `Arc<dyn IdentityStore>` إلخ؛ الافتراضي الحالي
  (ملفات + keystore داخلي) يبقى **تنفيذاً** لا بنية مفروضة.
- `perform_handshake(PeerBundleV4)` تستبدل البارامترات الثمانية؛ الـ bundle
  يحمل capabilities/tوقيعاً/انتهاءً فيُتحقَّق ككتلة واحدة قبل أي DH.
- فصل `no_std`-قابلية: إخراج crypto/session عن `std::fs`/tokio تدريجياً
  (feature `std` للتنفيذات، الأساسية بلا I/O) — شرط مسبق لأي profile
  مدمج/درون لاحق (ADR-003 مرحلة 5)، لا يُنفَّذ الآن كميزة بل كقيْد تصميم.
- سمات الإصدار: `pqc` يبقى مفعلاً افتراضياً؛ `p2p`/`ffi`/`wasm` خلف features.

### 3.3 ما لا يفعله الـ Core

لا شبكة، لا MQTT، لا سياسات، لا plugins، لا قرارات امتثال. من يحتاجها
يحقنها عبر Traits أو يبنيها فوق الـ Core في الـ SDK/Adapter.

## 4) Python SDK Architecture

### 4.1 الوضع الحالي (ملخّص F/Audit §2)

وحدات منخفضة جيدة الاختبار (`session`, `x3dh`, `ratchet`, `group`,
`storage`, `envelope`, `client`, `p2p`) لكن **بلا واجهة موحّدة**: المطور
يجلب prekeys ويبني الجلسات ويربط النقل يدوياً، والعميل يأخذ `payload_hex`
جاهزاً. الـ sync/async غير متكافئين.

### 4.2 البنية المستهدفة

```mermaid
flowchart TB
    Dev["كود المطوّر"] --> Facade["Sibna (async, context manager)<br/>واجهة موحّدة — جديدة"]
    Facade --> SMgr["SessionManager<br/>prekeys تلقائياً + جلسات"]
    Facade --> Out["Outbox دائم<br/>retry + receipts"]
    SMgr --> Sess["Session (الحالي)"]
    Sess --> Rat["DoubleRatchet (الحالي)"]
    Out --> Tr["Transport Protocol<br/>send/recv(bytes)"]
    Tr --> A1["RelayTransport (WS/REST)"]
    Tr --> A2["P2pTransport (الحالي p2p.py)"]
    Tr --> A3["MqttTransport (مرحلة IoT)"]
    Facade --> Store["Store Protocols<br/>Identity/Session/PreKey"]
    Store --> SImpl["SecureStorage (الحالي)"]
    Facade -. hooks .-> Pol["PolicyProvider / AuditProvider / Plugins"]
```

### 4.3 واجهات مقترحة (تصميم — ليست كوداً منفّذاً)

```python
from typing import Protocol
import sibna

# --- الواجهة الموحّدة التي يراها المطوّر ---
async with await sibna.Sibna.create(
    identity=my_identity,            # أو توليد تلقائي
    transport=sibna.transports.RelayTransport(server_url),  # أو MqttTransport(...)
    store=sibna.stores.SecureStorage(path="state.db", password=...),
    privacy=sibna.PrivacyProfile.standard(),   # padding/header-enc/cover
) as client:
    await client.send("device-001", {"status": "online"})
    msg = await client.receive(timeout=30)     # bytes آمنة، بعد dedup/replay
    await client.close()

# --- بروتوكولات التكامل (قابلة للحقن، قابلة للاختبار بـ fakes) ---
class Transport(Protocol):
    async def connect(self) -> None: ...
    async def send(self, frame: bytes) -> None: ...
    async def recv(self) -> bytes: ...
    async def close(self) -> None: ...

class SessionStore(Protocol):   # وIdentityStore/PreKeyStore بنفس النمط
    def load_session(self, peer: bytes) -> bytes | None: ...
    def save_session(self, peer: bytes, state: bytes) -> None: ...

class PolicyProvider(Protocol): # صلاحيات AI/أوامر — عند الأطراف فقط
    def authorize(self, peer: bytes, action: str, payload: bytes) -> bool: ...

class AuditProvider(Protocol):  # أحداث موقّعة عند الطرفين، لا داخل الخادم
    def record(self, event: AuditEvent) -> None: ...
```

- **`SibnaClient`/`AsyncSibnaClient` الحاليان يبقيان كطبقة توافق** تحت
  الـ facade (إصدارات v3)، ويُعاد بناؤهما داخلياً فوق `Transport` الموحّد
  لتصحيح انعدام التكافؤ sync/async (Audit §2.1-3).
- `Session` المنخفضة تبقى للمتقدمين؛ الـ facade يدير: جلب/رفع prekeys،
  إنشاء الجلسة عند أول رسالة، استمرارية الحالة عبر Store، والـ outbox.
- **Secure defaults:** PQ إلزامي عند تفاوض v4 (§6)، padding وheader-enc
  مفعّلان في الـ profile القياسي (إصلاح F3 بجعل الـ dummy مرتبطاً بالجلسة
  أو بإزالته من الافتراضي)، لا إرسال بلا توقيع (يبقى fail-closed الحالي).

### 4.4 Plugins وAdapters في الـ SDK

- **Adapter** = تنفيذ لـ `Transport` أو Store أو مزوّد هوية — حزمة Python
  صغيرة تعتمد على واجهات رسمية فقط.
- **Plugin** = مكوّن موثوق كودياً مقيّد الصلاحيات تصريحياً: manifest
  (`name, version, sibna_range, capabilities[], permissions[], config`)،
  يُفحص عند التحميل، يصل لواجهات ضيّقة (لا مواد سرية خام)، قابل للتعطيل.
  **لا يُدّعى عزل sandbox** — CPython لا يملكه (اعتراض مرحلة صفر §12).
- دورة حياة موحّدة: اكتشاف → تحقق manifest/توافق → منح صلاحيات → تشغيل
  معزول الأخطاء → تعطيل/إزالة نظيفة.

### 4.5 FFI/WASM (ADR-004)

تبقى كما هي: `core/src/ffi/mod.rs` (22 تصدير C) و`core/src/wasm.rs` (10 دوال)
كأسطح **تجريبية داخلية** خلف features، تُوثَّق حدودها (لا parity مضمونة،
لا releases رسمية)، وتُعاد كتابتها فوق Traits الـ Core عند الحاجة — دون
أي SDK رسمي آخر.

## 5) Unified Message Lifecycle (دورة حياة الرسالة الموحّدة)

```mermaid
sequenceDiagram
    participant A as المرسل (SDK)
    participant S as Session
    participant T as Transport
    participant R as Relay/Adapter
    participant B as المستقبِل (SDK)
    A->>S: send(peer, plaintext)
    S->>S: (إن لزم) X3DH+PQ بالتفاوض v4
    S->>S: ratchet encrypt (+padding, enc. header)
    S->>S: fragment إن تجاوز حدّ الرابط
    S->>S: seal: mailbox_token + sealed_sender (§6)
    A->>T: send(envelope_v4 bytes)
    T->>R: (WS/MQTT/P2P...)
    R->>R: verify proof/صرف token، dedup سريع، queue إن غاب
    R-->>B: push أو fetch بالـ mailbox token
    B->>B: unseal → fragment reassembly → ratchet decrypt
    B->>B: replay/dedup check قبل التسليم للتطبيق
    B-->>A: receipt (رسالة تحكّم مشفّرة اختيارية)
```

حالات الرسالة في الـ outbox (SDK): `queued → sending → sent →
acked(receipt) | expired`، مع `message_id` طرفي ثابت كـ idempotency key
عبر كل إعادة المحاولة — إعادة الإرسال لا تُنشاء رسالة ratchet جديدة،
بل تُعيد إرسال نفس الـ envelope (الخادم يردّ بـ dedup hit كـ ack).

## 6) Wire v4 — خطة التصميم (دون تنفيذ)

### 6.1 مبادئ الانتقال (ADR-002)

- **v3 مجمّد:** wire 10 الحالي لا يُكسر؛ أي إصلاح v3 أمني عاجل فقط.
- **v4 مستقل:** نسخة wire جديدة (`WIRE_VERSION=11` مقترحاً) بصيغة موثّقة
  من الصفر في المواصفة، لا تعديلات جانبية على v3.
- **تعايش صريح لا تخميني:** لكل peer يُخزَّن الـ profile المتفاوَض عليه
  (`wire_version, features, pq_policy`) في حالة الجلسة؛ المستقبِل يرفض أي
  رسالة لا تطابق profile الجلسة القائمة. **ممنوع** التخمين من البايتات
  أو محاولة صيغتين بالتناوب (لا silent fallback).
- **Relay مزدوج العقدة مؤقتاً:** يقبل v3 وv4 بمسارات منفصلة خلال نافذة
  هجرة موثّقة، ثم يُسقِط v3 (§12).

### 6.2 المكونات الجديدة في v4

| المكوّن | التصميم | ماذا يحلّ من F-findings |
|---|---|---|
| **Prekey Bundle v4** | الحقول الحالية + `wire_versions[]` + `features{}` (enc-header, pq, padding) + `min_wire` + `pq_policy(required\|optional)` — كلها موقّعة بمفتاح الهوية | F2 (تفاوض PQ صريح)، Downgrade Prevention |
| **Version Negotiation** | أعلى نسخة مشتركة ≥ حدّ الطرفين الأدنى؛ تُربَط في X3DH transcript (BLAKE3/HKDF) فلا يستطيع وسيط تغييرها دون كسر التوقيع | منع خفض صامت للنسخة أو الـ PQ |
| **Envelope v4** | `mailbox_token` بدل `recipient_id` الصريح؛ **لا `sender_id` على السطح إطلاقاً**؛ `sealed_sender` مشفّر بـ X25519 ephemeral نحو مفتاح المستقبِل المخصص؛ proof مضاد للسبام (§6.3) | F1 جذرياً |
| **Encrypted headers** | إلزامي في v4 (نقل تصميم Rust الحالي للطرفين كالمعيار الوحيد) | ربط الرسائل عبر `dh_public` |
| **Padding** | مقاسات-فئات (buckets) إلزامية الافتراضي في الـ profile القياسي | تحليل الحجم |
| **Fragmentation ext.** | ترويسة خفيفة (§10) — تُعرَّف في v4 وتُفعَّل في مرحلة DTN | روابط محدودة |
| **AD binding** | تفعيل §2.4 المحجوز: ‏`AD = IK_A‖IK_B‖wire‖profile` في AEAD | إغلاق F4 |

### 6.3 Sealed Sender وMailbox Tokens — التصميم (Primitive قياسية فقط)

1. **التسجيل:** الخادم يعرف حساباً (`account_handle` عشوائي) لا يحتاج
   أن يساوي مفتاح الهوية؛ يربطه بـ device keys موثّقة عند التسجيل.
2. **Mailbox token:** المستقبِل يشتق `token_i = HMAC(mailbox_key, i‖epoch)`
   بمفتاح يعرفه وحده؛ يسلّم الخادمَ الـ token الحالي فقط، ويدوّره عند
   الجلب/الإفراغ. الخادم يوجّه ويخزّن تحت الـ token دون معرفة الهوية.
   (الخادم يعرف حتماً: الـ token، التوقيت، فئة الحجم — يُقال صراحة §11.)
3. **Sealed sender:** المرسل يبني ephemeral X25519 نحو مفتاح
   sealed-sender المعلن للمستقبِل، ويشفّر `(sender_identity, sender_device,
   sender_signing_pk, expiry)` بـ ChaCha20-Poly1305 + HKDF (نفس عائلة
   بدائيات المشروع؛ النمط مستوحى من Signal sealed sender دون نسخ صيغته).
   المستقبِل يتحقق من التوقيع وحداثة الشهادة/الوقت قبل فكّ الـ ratchet.
4. **مكافحة السبام بلا هوية:** بدل ربط JWT بالمرسل (حالياً)، يصرف الخادم
   «رموز معدل» عمياء (blind-issued rate tokens) عند التسجيل/التجديد؛
   كل envelope يحمل رمزاً يُستهلَك مرة واحدة. الخادم يحدّ المعدل دون
   معرفة *من* أرسل. (تفصيل البروتوكول الدقيق: عمل تصميمي في §6.5.)
5. **الـ cover traffic** في v4 profile اختياري بمعدل ثابت (constant-rate)
   عبر dummy-ciphertexts حقيقية مرتبطة بالجلسة — لا الـ dummy الفارغ الحالي.

### 6.4 Downgrade Prevention وقواعد الرفض

- أي نقصان في structures التفاوض (غياب PQ حيث طُلِب، نسخة أقل من
  `min_wire` المحلي، feature إلزامية غائبة) ← رفض صريح بخطأ مكتوب.
- لا يوجد `try-v4-then-v3` في أي مسار؛ التبديل بين الأجيال قرار **جلسة**
  يُبنى بهاندشيك جديد كامل، لا تخمين لكل رسالة.
- الـ Relay لا يملك أي مفتاح؛ لا يستطيع فرض خفض — التوقيعات على الـ bundle
  والـ transcript تجعله معطوباً عند العبث.

### 6.5 أسئلة تصميم مفتوحة قبل التجميد (تُحسم في مراجعة v4)

- صيغة الـ blind rate tokens الدقيقة (حمولة/استهلاك/إلغاء).
- عمر الـ mailbox token وسياسة تدويره تحت الـ push الفوري مقابل الجلب.
- هل يكون الـ inner-signature (provenance) جزءاً من v4 الأساسي أم
  extension اختيارية للمجموعات/AI (يوصى: extension).
- إبقاء WebRTC signaling كما هو (خارج envelope v4) أم دمجه.

## 7) Relay Server Architecture (المستهدف)

```mermaid
flowchart LR
    WS["WS /v1 (v4)<br/>mailbox routing"] --> Q["Queue (redb)<br/>token → envelopes, TTL"]
    REST["REST<br/>prekeys, tokens, anchor"] --> DB["DB<br/>bundles, tokens, dedup, anchors"]
    WS --> DB
    Legacy["مسار v3 (مجمّد)<br/>حتى نهاية نافذة الهجرة"] --> Q
```

- في v4: لا `sender_id`، لا JWT-subject binding للرسائل؛ auth الجلسة
  (`challenge/prove` الحالي) يبقى لإدارة الحساب/الرموز، لا لكشف المرسل.
- الـ server **أعمى تصميمياً**: أي حقل جديد يُضاف للـ envelope يجب أن
  يمرّ بسؤال «هل يحتاجه الخادم لل_routing_ فقط؟» — وإلا فهو داخل الـ sealed box.
- اختبار المعمارية الحاسم يُكتب الآن تصميمياً: **server-view test** —
  يؤكد أن حالة الخادم وسجلّاته بعد تبادل رسائل لا تحتوي أي هوية مرسل/
  مستقبل (يُشغَّل في مرحلة التنفيذ كحارس انحدار).

## 8) Identity and Key Management

| الدورة | المسؤولية |
|---|---|
| إنشاء هوية | SDK (Ed25519+X25519 الحالية)؛ بذرة عبر `RandomSource` قابل للحقن |
| إثبات SPK/bundle | Protocol (توقيعات كاملة قبل DH — قائم) + v4 يضيف capabilities موقّعة |
| توزيع Prekeys | Relay = دليل؛ SDK يجلب/يرفع ويدوّر (إصلاح F5: ملكية التدوير للـ SDK مع تنبيه نفاد صريح، لا مهمة خلفية صامتة) |
| التحقق من الأقران | Safety numbers (قائم) + pinning اختياري؛ TOFU موثّق لا مخفي |
| تعدد الأجهزة | Phase لاحقة بعد v4: مزامنة جلسات بتصميم SESAME-like (غير موجود اليوم — لا يُدّعى)؛ الـ device-link الحالي للـ anchor فقط |
| تخزين المفاتيح | عبر Store Protocols؛ الافتراضي: الحالي المشفّر Argon2id؛ مستقبلاً Signer trait يفتح HSM/PKCS#11 لمرحلة البنوك دون لمس النواة |
| استمرارية الجلسة | إصلاح §3.5 تصميمياً: حالة DH معمّاة محفوظة عبر Store (لا إعادة اشتقاق صامتة ولا re-handshake قسري) — شرط DTN |

## 9) Transport Architecture

عقد الـ transport الوحيد: **نقل إطارات bytes ثنائي الاتجاه** مع إعلان
قدرات صريح (`max_frame`, `reliable?`, `ordered?`, `delay_profile`).
الـ envelope لا يفترض أيّاً منها؛ الـ reliability تُبنى فوقه (§10).

| Adapter | المرحلة | ملاحظات تصميمية |
|---|---|---|
| Relay WS/REST | قائم (يُعاد فوق العقد) | الافتراضي الحالي والمرجع الاختباري |
| P2P TCP/mDNS | قائم | يبقى؛ الاكتشاف بلا هوية صريحة في v4 |
| MQTT | **أول إثبات (ADR-003)** | topics مشتقة من mailbox token (لا هوية في الـ topic)؛ QoS1 + dedup طرفي؛ broker غير موثوق |
| UDP/Serial/UART/CAN | مرحلة درونات | إطارات صغيرة ← fragmentation إلزامي، حدود طاقة/زمن |
| CoAP | IoT موسّع اختياري | فوق UDP؛ نفس الـ Transport contract |

## 10) Reliability and DTN Architecture

- **Outbox (SDK، عبر Store):** رسائل دائمة قبل الإرسال الأول؛ retry بتراجع
  أسّي + jitter؛ انتهاء صريح للمطوّر لا ضياع صامت. الإيصال (receipt)
  رسالة تحكّم **مشفرة داخل الجلسة** (لا metadata على السطح).
- **Fragmentation:** طبقة بين الـ envelope والـ transport؛ ترويسة موجزة
  (`msg_hash, idx, total, frag_len`) مصادَقة بربطها بهوية الـ envelope
  (hash شامل في الترويسة أو توقيع frag-key مشتق) — التفصيل الدقيق في
  مراجعة v4 (§6.5). إعادة التجميع بحدود أحجام صارمة ضد إغراق الذاكرة.
- **DTN:** الـ store-carry-forward يصبح SDK/store-level (طابور دائم +
  جدولة)؛ الخادم/العقد الوسيطة تحمل **envelopes مجمّدة** دون فهمها؛
  custody transfer بين العقد تُصمَّم عند مرحلة الأقمار (5) لا الآن.
- **Idempotency:** `message_id` طرفي ثابت + dedup ثلاثي الطبقات
  (transport إعادة إرسال، relay dedup الحالي، ratchet replay check).

## 11) Security Threat Model (محدّث لـ v4 — ملخّص)

| المهاجم | في v3 اليوم | هدف v4 المعلن بصراحة |
|---|---|---|
| Relay خبيث/مخترق | يرى الطرفين والتوقيت والحجم؛ لا المحتوى | لا يرى هوية المرسل ولا هوية المستقبِل؛ يرى token+توقيت+فئة حجم فقط |
| مراقب شبكة سلبي | IP + هيدر صريح + حجم/توقيت | IP للـ relay (أو Tor اختيارياً)؛ هيدر مشفّر؛ التوقيت/الحجم يبقيان |
| MITM نشط | TOFU حتى safety-number | كما اليوم؛ bundle v4 الموقّع يمنع خفض النسخة/PQ |
| طرف مخترق محلياً | مفاتيح compromised لفكّ المسروق | FS/PCS كالمعيار؛ تخزين Store مشفّر؛ rollback محمي بالـ anchor القائم |

**غير الأهداف المعلنة:** إخفاء العلاقة عن مراقب عالمي بلا cover-traffic
معدل-ثابت مفعّل؛ إخفاء التوقيت عن الخادم؛ أي ادعاء امتثال بنكي/حكومي.

## 12) Versioning, Migration, and Source-Parity

- **الجدول:** v3 (wire ≤10) مجمّدة وتعمل ← v4 (wire 11) تتعايش عبر relay
  مزدوج ← إعلان نهاية v3 (EOL) بمهلة ≥ إصدارين ← إسقاط مسار v3 من الخادم.
  الـ SDK يعلن قدراته، ويختار profile كل peer عند الهاندشيك فقط (§6.4).
- **Source-Parity CI (ADR-001):** سكربت `scripts/check_sdk_parity.py`
  (يُبنى في مرحلة التنفيذ) يحسب manifest تجزئة شجرة `sdks/python/sibna`
  ويقارنه بنظيره في `libsa` عند كل release؛ ناشر آلي ينسخ المصدر الرسمي
  إلى مستودع التوزيع — `libsa` لا يقبل commit كود بشري مباشر أبداً.
- نافذة الهجرة تُدار باختبارات v3↔v3 وv4↔v4 ورفض متقاطع صريح v3↔v4
  (لا ترجمة تلقائية بين الصيغ).

## 13) Feature Parity Matrix — المستهدف بعد v4

| الميزة | Protocol v4 | Relay | Python SDK | الاختبار |
|---|---|---|---|---|
| X3DH + PQ negotiated | ✅ تصميم §6.2 | bundles | facade تلقائي | vectors + downgrade attacks |
| Ratchet + enc. headers إلزامي | ✅ | — | ✅ | interop إجباري |
| Sealed sender + mailbox | ✅ §6.3 | أعمى | ✅ | server-view test |
| Padding buckets | ✅ | — | profile افتراضي | size-class assertions |
| Fragmentation/DTN | ✅ ext | carry مجمّد | outbox+reassembly | chaos/intermittency sim |
| MQTT adapter | contract | — (broker خارجي) | ✅ مرحلة IoT | live-broker E2E |
| Receipts/outbox/retry | دلالات | dedup ack | ✅ SDK | fault-injection |
| Plugins/policy/audit hooks | حدود (§10 الرؤية/هنا §4.4) | — | ✅ | صلاحيات manifest tests |
| AI-agent identity/policy | قناة+provenance ext | — | مثال مرجعي | tool-call provenance test |
| HSM/PKCS#11 signer | trait | — | مرحلة بنوك متأخرة | Signer fake + HSM حقيقي لاحقاً |

## 14) Testing and Interoperability Strategy

1. **إصلاحات فورية للبوابات (قبل v4):** F8 (`#[ignore]` أو fixture مدمج
   افتراضياً لاختبارات الـ runtime-fixture)، وتوحيد أوامر README مع
   قوائم CI المنتقاة فعلياً، وعدّادات HANDOFF مولّدة لا يدوية.
2. **Vectors مدمجة أولاً** لكل صيغة جديدة (driven بـ vectors كما نجح مع
   المجموعات) — كلٌّ من Rust وPython يولّد ويتحقق من الآخر في CI.
3. **Runner مرتّب واحد** (`run_interop`) يملك تسلسل التوليد صراحةً،
   ويُشغَّل عند كل تغيير wire — البوابة الإلزامية قبل أي release.
4. **اختبارات خصوصية سالبة:** server-view (F1)، header-linkability،
   dummy-distinguishability (F3)، downgrade (F2) — الفشل فيها يمنع الإصدار.
5. **محاكاة شبكات:** تأخير/فقدان/انقطاع/ترتيب عشوائي على الـ Transport
   بـ fakes حتمية (deterministic chaos) لاختبار outbox والتجزئة وDTN.
6. القائم ويُحفَظ: proptest، offensive tests، fuzz targets، Kani (جزئي)،
   cargo-deny/audit، live-server integration tests.

## 15) خطة التنفيذ المرحلية (بعد اعتماد هذه الوثيقة — ADR-003)

| المرحلة | النطاق | المخرج القابل للقبول |
|---|---|---|
| **P-A أساس** | إصلاحات الادعاءات F1/F3/F7/F8؛ Traits في Rust + Protocols في Python؛ facade ‏`Sibna` فوق الحالي؛ توحيد sync/async؛ استمرارية جلسة عبر Store | المطور يبني عميلاً كاملاً بلا لمس prekeys؛ كل اختبارات اليوم خضراء + F8 مغلق |
| **P-B ‏Wire v4** | المواصفة ← Rust ← Relay (أعمى) ← Python ← vectors+interop؛ تعايش v3 مجمّد | رسائل v4 طرف-لطرف عبر relay أعمى مثبت باختبار server-view؛ رفض خفض/تقاطع صريح |
| **P-C ‏IoT/MQTT** | `MqttTransport` + demo أجهزة حقيقية/محاكاة (ADR-003 خطوة 2) | بيانات مشفرة عبر broker غير موثوق تعمل وتُعاد |
| **P-D ‏DTN** | fragmentation مفعّل، outbox/chaos، store-carry عبر عقد وسيطة | تسليم بعد انقطاع طويل بمحاكاة مجدولة |
| **P-E ‏AI Agents** | هوية وكيل + `PolicyProvider` + provenance extension + مثال orchestration | وكيلان يتبادلان tool-calls موثّقة بصلاحيات مرفوضة عند التجاوز |
| **P-F ‏Drones/Satellite** | Adapters ‏UDP/Serial + profile مقيّد (أحجام/طاقة) + custody لاحقاً | أوامر موثّقة المصدر منتهية الصلاحية، لا بديل عن أنظمة السلامة |
| **P-G ‏Enterprise** | Signer=HSM/PKCS#11، تكامل بنكي/بلوكشين off-chain فقط، تقييمات امتثال خارجية | لا ادعاء جاهزية قبل اعتماد خارجي |
| **P-H ‏إصدار مستقر** | تدقيق خارجي، توثيق EN كامل، CODE_OF_CONDUCT/GOVERNANCE، Source-Parity CI حيّ | إصدار موثّق قابل لإعادة البناء والتحقق |

كل مرحلة: Protocol Capability → Python SDK Support → Integration Tests
(قاعدة الرؤية §3)، ولا انتقال بوجود F-findings مفتوحة في نطاقها.

## 16) بوابة المراجعة — ما المطلوب منك لاعتماد التصميم

1. اعتماد/تعديل §6.3 (Sealed Sender + mailbox + blind rate tokens) أو اختيار بديل.
2. اعتماد §6.5 إجابات الأسئلة المفتوحة الأربع — أو تأجيلها صراحةً لمراجعة v4 التفصيلية.
3. تأكيد نافذة تعايش v3/v4 ومهلة EOL لـ v3 (§12).
4. تأكيد ترتيب P-A…P-H كما هو، خصوصاً MQTT قبل DTN الكامل (ADR-003).

**عند الاعتماد:** تبدأ P-A فقط (أساس + إصلاحات ادعاءات/اختبارات)، بلا لمس
Wire format. لا يُكتب أي كود v4 قبل وثيقة مواصفة v4 منفصلة ومراجعتها.

---
*Phase 1 Architecture — Sibna Protocol + Python SDK Unified Design.
الخطوة التالية: مراجعتك لهذه الوثيقة ثم اعتماد (أو تعديل) بنود §16.*
