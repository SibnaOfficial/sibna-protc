# Mobile Agent Testers — دليل الإعداد المقترح

> **ملاحظة مهمة حول المشروع الحالي:** `sibna_protocolbug` هو مشروع Rust + Python SDK + تطبيق سطح مكتب PySide6، وليس مشروع موبايل. لذلك **ما تمش تشغيل** Mobile Agent Testers ولا إنشاء ريپو/Workflow. هاد الملف غير شرح وإعدادات مقترحة لمشروع موبايل مستقبلي، وتنتظر موافقتك قبل أي تنفيذ.

## شنو هو؟

[Mobile Agent Testers](https://github.com/pierridotite/mobile-agent-testers) قالب GitHub Actions يشغّل **20 مختبر ذكاء اصطناعي على 20 هاتف/محاكي بالتوازي** (Android emulators + iOS Simulators) بـ **14 لغة** منها **العربية (RTL)**، على GitHub runners. كل مختبر:

- يتبع persona معينة (الجهاز، اللغة، حجم الخط، الثيم، الشبكة...).
- يستعمل التطبيق كيف مستخدم جديد أو ينفذ brief/feature أو يعيد إنتاج bug.
- يكتب تقريرا مع screenshots وخطوات، والنتائج مشفّرة بمفتاحك العمومي.

يدعم Flutter، React Native/Expo، Native Kotlin/Swift، KMP، Capacitor/Ionic، NativeScript، .NET MAUI. المختبرات **ليست بديلا عن E2E tests** للدفع/تسجيل الدخول/سلامة البيانات، والنتائج غير حتمية.

## التكلفة والوقت (من README الرسمي)

| السيناريو | الوقت التقريبي | تكلفة استعمال الموديل |
|---|---|---|
| 4 مختبرين (demo: 2 Android + 2 iOS) | ~20 دقيقة | ~$0.87 |
| 10 مختبرين (مثال AnkiDroid) | أقل من 10 دقائق | ~$4.69 |
| 20 مختبر (10 Android + 10 iOS، LocalSend، 14 لغة) | ~69 دقيقة | ~$4.62 |
| متوسط لكل هاتف | 4–8 دقائق عمل agent + build/boot | وسيط ~$0.27، 90% ~$0.48 (وأحيانا ~$0.14 بعد تحسينات ديسمبر) |

- GitHub runners **مجانية للريپوهات العمومية**. في الريپو الخاص، دقائق macOS تُحسب ×10.
- حدود أمان مدمجة: حد أقصى $3 و400 turn لكل agent، 120 دقيقة لكل job، وblock_hosts لمواقع analytics.
- يمكن استعمال مزودين متوافقين مع Anthropic أو `codex:<model>` / `gemini:<model>` / `opencode:<provider>/<model>` (مع `LLM_API_KEY` في secrets).

## المتطلبات

1. ريپو GitHub عمومي أو خاص فيه تطبيق موبايل قابل للبناء (Android و/أو iOS).
2. `gh` CLI مربوط بحساب GitHub.
3. مفتاح API للموديل (Anthropic افتراضيا، أو مزود متوافق) + موافقتك على التكلفة.
4. على Windows: PowerShell لتنفيذ `setup.ps1` (يولّد زوج مفاتيح التشفير + secrets).
5. حساب Apple Developer / Google Play فقط إذا احتجت builds موقّعة؛ للـ debug builds عادة يكفي الريپو.

## خطوات الإعداد المقترحة (لا تُنفّذ إلا بموافقتك)

```powershell
# 1) إنشاء ريپو من القالب (عمومي حتى تكون runners مجانية)
gh repo create my-testers --public --template pierridotite/mobile-agent-testers --clone
cd my-testers

# 2) إعداد المفاتيح والـ secrets (Windows)
.\setup.ps1

# 3) تشغيل demo خفيف: 2 Android + 2 iOS
gh workflow run agent-testers.yml
```

لتشغيل مختبر عربي (persona `layla`، Android، ar-EG، RTL) فقط:

```powershell
gh workflow run agent-testers.yml `
  -f source_repo=you/app `
  -f app_id=com.you.app `
  -f android_personas=layla `
  -f ios_personas=none
```

كل الـ 20 persona:

```powershell
gh workflow run agent-testers.yml `
  -f source_repo=you/app -f app_id=com.you.app `
  -f android_personas=all -f ios_personas=all
```

بعد انتهاء التشغيل:

```bash
bash scripts/collect.sh <run id>     # يفك تشفير التقارير ويكتب runs/<id>/SUMMARY.md
python3 scripts/dashboard.py runs/<id>
```

## إعدادات Workflow مقترحة (مقتطف)

القالب يحتوي أصلا على `.github/workflows/agent-testers.yml`. أهم المدخلات:

```yaml
on:
  workflow_dispatch:
    inputs:
      source_repo:        { default: "you/app" }       # owner/name
      app_dir:            { default: "." }             # مجلد التطبيق (package.json / pubspec.yaml)
      app_id:             { default: "com.you.app" }   # Android package / iOS bundle id
      framework:          { default: "auto" }          # auto|flutter|expo|react-native|native|kmp|capacitor|...
      android_personas:   { default: "anna,malik" }    # أو all / none / layla,...
      ios_personas:       { default: "clara,jonas" }   # أو all / none
      brief:              { default: "AGENT_BRIEF.md" } # أو briefs/improve.md / briefs/reproduce.md / custom
      model:              { default: "sonnet" }        # أو haiku / opencode:<provider>/<model> / codex:<model>
      block_hosts:        { default: "app.posthog.com eu.i.posthog.com us.i.posthog.com graph.facebook.com api.mixpanel.com api2.amplitude.com" }
      record_video:       { default: false }
      replay_path:        { default: false }           # Android تجريبي
      map:                { default: "none" }          # robot | robot+agent | robot+haiku | changes
```

Secrets المقترحة (تُضاف من GitHub Settings → Secrets، وليس في الكود):

- `LLM_API_KEY` (أو `ANTHROPIC_API_KEY` حسب الموديل) — للموديل.
- `SOURCE_REPO_TOKEN` — فقط إذا كان ريپو التطبيق خاص (read-only).
- `BUILD_ARGS` — اختياري لأسرار build مؤقتة (لا تستعمل مفاتيح طويلة الأمد).
- نتائج التشفير: `results_public.pem` داخل الريپو والمفتاح الخاص عندك محليا (من `setup.ps1`).

## تكامل مع OpenCode

- القالب يدعم `model: opencode:<provider>/<model>` على كل المنصات (يتطلب `LLM_API_KEY` في secrets).
- مثال: `-f model=opencode:zen/deepseek-v4.1-flash-free` (تأكد أن الموديل متاح في GitHub Actions ويقبل الاستدعاء بالمفتاح).
- لا تشغّل أي workflow تلقائيا؛ دائما اطلب موافقة المستخدم واذكر التكلفة والوقت المتوقعين.

## الخلاصة

- **الحالة الآن:** جاهز كوثيقة/إعداد مقترح فقط؛ لم يُنشأ ريپو ولم يُشغّل أي workflow.
- **الخطوة التالية تحتاج موافقتك:** اختيار ريپو التطبيق، الموديل، عدد المختبرين (مثلا `layla` فقط أولا)، ثم إنشاء الريپو وتشغيل الـ demo.
