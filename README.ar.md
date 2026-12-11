[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md) · [Kurmancî](README.ku.md) · [Español](README.es.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md)

# NextShield — بوابة حماية البيانات في NextLife

**الحالة:** نموذج أولي قابل للتشغيل وغير جاهز للإنتاج. تخفي الواجهة البيانات في النص وتعيد القيم الأصلية بعد استلام استجابة الذكاء الاصطناعي. يمكن لخدمة NextAI استخدام واجهة API المحلية قبل الاتصال بالنماذج الخارجية. تبقى مفاتيح الاستعادة داخل ذاكرة الخادم لمدة 15 دقيقة.

لا تضمن القواعد اكتشاف جميع البيانات الشخصية؛ يجب إجراء مراجعة بشرية ولا يجوز تجاوز سياسات CONFIDENTIAL وRESTRICTED. النشر الحقيقي يتطلب NextID وNextRole. الإعداد وواجهة API: [README](README.md). المرجع: [PII-Shield](https://github.com/human-centered-computing/pii-shield).


**API:** `POST /api/v1/encode` · `POST /api/v1/decode` · `DELETE /api/v1/sessions/{session_id}`.

## تكامل NextLife — نموذج محلي

تتوفر الوحدة في واجهة NextLife المشتركة بأربع لغات عبر `/nextshield`. تتطلب طلبات المتصفح رمز NextID موقّعًا بخوارزمية RS256 للجمهور `nextshield-api` مع `institution_id` المحدد وصلاحية `nextshield.view`. اضبط `NEXTSHIELD_ISSUER` و`NEXTSHIELD_JWKS_URL` و`NEXTSHIELD_INSTITUTION_ID`. يبقى سر الخدمة لاستدعاءات NextAI الموثوقة فقط ولا يُرسل للمتصفح. ترتبط الجلسة بصاحبها المعتمد؛ لا يمكن لمستخدم آخر أو خدمة أخرى استعادة بياناتها حتى مع مفاتيح الجلسة. [NextConfig](https://github.com/human-centered-computing/nextconfig/tree/main/harran.edu.tr/NextShield). الكشف النصي غير مكتمل ولا يعني ذلك الموافقة على الإنتاج.

استُلهم من مراجعة PII-Shield استيراد TXT/CSV/TSV/MD والإخفاء اليدوي للنص المحدد وقاموس خاص بصاحب الجلسة ومسار من ثلاث خطوات. التنفيذ مستقل دون نسخ الكود أو الأصول. [المرجع](https://github.com/human-centered-computing/pii-shield/tree/23e10f7275a1f0491b7ec5aecc97c40d1456e709). PDF وDOCX وUDF وOCR وNER مخططة. لا يُرسل القاموس للنموذج الخارجي ولا تحفظه هذه الواجهة بشكل دائم.
