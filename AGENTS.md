# AGENTS.md — قواعد العمل في المشروع

## سياق المشروع الحالي

- **Sibna Protocol**: Rust core (`core/`), relay server بـ Axum (`server/`), Python SDK (`sdks/python/`), وتطبيق سطح مكتب PySide6 (`desktop_app/`).
- المشروع الحالي **ليس مشروع موبايل**: لا يوجد Expo / React Native / Flutter / SwiftUI / Android native. لذلك لا تضف تبعيات موبايل ثقيلة للمستودع بلا طلب صريح.
- الأدوات والـ Skills التالية مثبتة **عالميا** وتعمل في OpenCode عبر `~/.agents/skills/` و`~/.config/opencode/opencode.jsonc`، وتُستعمل عند العمل على مشاريع موبايل مستقبلية أو عند الطلب.

## قواعد الاستعمال التلقائي

- **تصميم أو تعديل أي شاشة موبايل**: استعمل `appllama-app-design-skill` (Appllama). إذا كان المشروع SwiftUI استعمل `swiftui-pro` (SwiftUI Agent Skill). إذا كان المشروع Expo استعمل Expo Skills (`expo-overview` أولا ثم الـ Skill المناسبة).
- **بعد أي تعديل كبير في الواجهة**: شغّل Unslop Anything (`unslop-anything`) واصلح الملاحظات بلا ما تبدّل الهوية البصرية.
  - مثال: `npx -y unslop-anything detect <path>` ثم عالج النتائج حسب `SKILL.md`.
- **عند كتابة كود يمس Auth أو API أو قاعدة بيانات أو رفع ملفات أو دفع**: طبّق قواعد SAST Skills على الجزء المعدّل فقط (ابدأ بـ `sast-analysis` إذا لزم، ثم الـ Skills المناسبة مثل `sast-missingauth`, `sast-jwt`, `sast-idor`, `sast-sqli`, `sast-xss`, `sast-fileupload`, `sast-businesslogic`, `sast-hardcodedsecrets`...).
- **قبل ما تقول "خلصت" في مهمة موبايل**: اختبر بالـ Mobile MCP (`mobile-mcp`) إذا كاين جهاز/محاكي متاح. إذا ما كاش، قول بلي ما اختبرتش على جهاز.
- **قبل أي build للإنتاج أو submit**: شغّل App Store Compliance (`app-store-compliance`) واعرض النتيجة. إذا كاين خطر حرج (critical)، وقّف وما ترسلش.
  - الـ guard التلقائي مثبت كـ OpenCode plugin ويوقف أوامر submit/upload الحرجة؛ لا تحاول تجاوزه.
- **كي نطلب صور المتجر أو ASO**: استعمل `app-store-screenshots` (App Store Screenshots).
- **كي نطلب نفهم ميزة في تطبيق آخر**: استعمل REA (`reverse-engineer-anything`) **فقط** في حدود القانون وعلى برامج عندك الحق القانوني تفحصها. ممنوع نسخ كود محمي أو تجاوز حماية. اعطني تصميما أصليا مستوحى من الفكرة، ماشي نسخة.
- **كي نطلب نشر**: حضّر Fastlane واعرض خطة النشر، واستنى موافقتي الصريحة قبل التنفيذ. ممنوع تنشر فعليا بلا موافقة.
- **كي نطلب اختبارا شاملا قبل الإطلاق**: اقترح Mobile Agent Testers مع تقدير الوقت والتكلفة (راجع `docs/mobile-agent-testers.md`)، واستنى موافقتي قبل إنشاء ريبو أو تشغيل أي workflow.

## أدوات ومسارات مرجعية

- Skills عالمية: `~/.agents/skills/<name>/SKILL.md`
- إعداد OpenCode: `~/.config/opencode/opencode.jsonc`
- MCP servers: `rea` (REA) و`mobile-mcp` (Mobile MCP) تحت مفتاح `mcp`.
- App Store Compliance plugin/guard: `~/.config/opencode/plugins/app-store-compliance.js` و`~/.config/opencode/hooks/app-store-compliance-guard.sh`.
- تفاصيل Mobile Agent Testers: `docs/mobile-agent-testers.md`.
