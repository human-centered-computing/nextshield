# NextShield — بوابة حماية البيانات في NextLife
[English](README.md) · [Türkçe](README.tr.md) · [Deutsch](README.de.md) · [العربية](README.ar.md)

**الحالة:** نموذج أولي قابل للتشغيل وغير جاهز للإنتاج. تخفي الواجهة البيانات في النص وتعيد القيم الأصلية بعد استلام استجابة الذكاء الاصطناعي. يمكن لخدمة NextAI استخدام واجهة API المحلية قبل الاتصال بالنماذج الخارجية. تبقى مفاتيح الاستعادة داخل ذاكرة الخادم لمدة 15 دقيقة.

لا تضمن القواعد اكتشاف جميع البيانات الشخصية؛ يجب إجراء مراجعة بشرية ولا يجوز تجاوز سياسات CONFIDENTIAL وRESTRICTED. النشر الحقيقي يتطلب NextID وNextRole. الإعداد وواجهة API: [README](README.md). المرجع: [PII-Shield](https://github.com/human-centered-computing/pii-shield).


**API:** `POST /api/v1/encode` · `POST /api/v1/decode` · `DELETE /api/v1/sessions/{session_id}`.
