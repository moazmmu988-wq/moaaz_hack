# moaaz_hack

**كيت فحص ويب موديولار — معمول لمهام الـ bug bounty.**

شغّال على Termux وعلى أي لينكس فيه Python 3. كل حاجة مكتوبة بايثون، ومن غير ما تحتاج تنصّب أي مكتبة خارجية. لو عندك الأدوات الكبيرة (nmap / nuclei / sqlmap / dalfox / ffuf) هيستخدمها، ولو مش عندك هيشتغل بفحوصاته هو — نفس الشغل، بس بكوده.

> ⚠️ **اقرأ ده الأول:** الأداة دي للفحص الأخلاقي بس. تستخدمها **على أنظمة تملكها أو معاك تصريح مكتوب بفحصها**. لو بتشتغل على برنامج bug bounty، لازم تلتزم بالـ scope المنشور بتاعه حرفيًا. أي استخدام على سيرفر مش بتاعك ومن غير تصريح ممكن يكون جريمة. المسؤولية عليك.

---

## التحذير باختصار

- فحص سيرفرك انت، أو لاب محلي: تمام.
- فحص سيرفر عميل معاك منه تصريح مكتوب: تمام، وفي حدود التصريح.
- فحص برنامج bug bounty: تمام، بس **جوه الـ scope المنشور بس**.
- فحص أي حاجة تانية: لأ. متعملهاش.

عشان كده الأداة نفسها بتسألك على الـ scope وبترفض تفحص هدف برّه.

---

## التثبيت

```bash
git clone https://github.com/moazmmu988-wq/moaaz_hack.git
cd moaaz_hack
sh install.sh
```

`install.sh` بيعمل symlink للأمر `moaaz_hack` في أول مكان كتابة يقدر عليه (`$PREFIX/bin` على Termux، وبعده `/usr/local/bin`، وبعده `~/.local/bin`، وبعده `~/bin`). لو ملقاش مكان قابل للكتابة هيقولك تشغّله مباشرة.

بدون تثبيت خالص:

```bash
python3 moaaz_hack.py
```

محتاج Python 3 بس. مفيش `pip install` ومفيش requirements.

## نسخة فايل واحد (من غير مجلد)

لو عايز تشغّله على طول من غير مجلد ولا `install.sh` ولا `cd`، فيه نسخة كاملة في فايل واحد: `single/moaaz_hack.py`.

- نزّل الفايل وحطه في أي مكان (الـ Download، الـ home، أي فولدر).
- شغّله من المكان اللي انت واقف فيه:

```bash
python3 moaaz_hack.py
```

الفايل ده فيه كل الموديولات جوّه، وبتتفكّ وقت التشغيل، فمش محتاج `modules/` ولا أي حاجة جنبه. نفس المنيو، نفس الأدوات، نفس سؤال الـ scope، ونفس اسمك في الهيدرز (`moaaz_hack/4.0 (bug-bounty researcher: <handle>)` و `X-Researcher`). التقرير والـ `scope.json` في نفس أماكنهم زي النسخة الموديولار.

الفرق الوحيد إنك مش هتعدّل موديول لوحده — لو عايز تعدّل في الكود، استخدم النسخة الموديولار.

---

## طريقة التشغيل

```bash
moaaz_hack 127.0.0.1:8000
```

أو من غير هدف، وهو هيسألك:

```bash
moaaz_hack
```

الهدف ممكن يكون دومين، أو `ip:port`، أو URL كامل. لو مش كاتب `http://` هو بيحطها لوحده.

---

## المنيو

الأداة منيو تفاعلي. دي كل الاختيارات:

| # | الاختيار | بيعمل ايه |
|---|----------|-----------|
| **1** | Full scan | كل الفحوصات تحت، بالترتيب، في مرة واحدة |
| **2** | Ports | فحص البورتات — بـ `nmap` لو متسطّب، وإلا بفحصه هو (threaded) |
| **3** | Web | هيدرز الحماية، المسارات المخفية (بـ `ffuf` لو موجود)، `robots.txt`، زحف وجمع المداخل والباراميترز، أوامر HTTP، CORS، Host header، التشفير، WAF |
| **4** | SQL injection | فحص حقن SQL بالـ error-based + عدّ الأعمدة، وبعدها `sqlmap` لو متسطّب |
| **5** | XSS | اختبار الانعكاس (reflected) + فحص CSRF، وبعده `dalfox` لو متسطّب |
| **6** | Files | قراءة الملفات (LFI / path traversal)، فورمات رفع الملفات، ملفات النسخ الاحتياطي، NoSQL |
| **7** | IDOR وأصحابه | IDOR (تغيير الأرقام في الروابط)، Open redirect، SSRF، حقن أوامر |
| **8** | Sessions | باسوردات افتراضية، JWT، أعلام الكوكيز، تحت الدومينات |
| **9** | Templates | `nuclei` لو متسطّب + مجموعة قوالبه هو (مسارات وبصمات ردود) |
| **10** | Lab | يشغّل سايت مصاب محلي (SQLi/XSS/LFI) على جهازك ويفتحه في البراوزر — للتجربة والتعلم |
| **11** | Open report | يفتح التقرير الأخير تاني |
| **12** | Change target | تغيير الهدف والـ scope |
| **13** | Typing speed | سرعة الكتابة على الشاشة (1 بطيء / 2 عادي / 3 سريع) |
| **14** | Browser | يفتح صفحة على موبايلك ويقرا اللي ظاهر على الشاشة , محتاج روت، وبيشتغل من Termux نفسه بس، مش من Kali chroot عشان `su` و`am` و`uiautomator` مش موجودين جواه |
| **0** | Exit | خروج |

---

## الـ scope: بيتسأل قبلك، وبيمنعك برّه

أول ما تختار فحص، الأداة بتفتح **SCAN SETUP** وبتسألك:

1. **اسمك / الـ handle بتاعك** على موقع الـ bug bounty.
2. **البرنامج** (اسمه أو اللينك بتاعه).
3. الأداة بتحاول تقرا صفحة البرنامج وتطلّع منها النطاقات المسموحة، وبتوريك القايمة وتسألك تأكدها. لو مقدرتش تقرا الصفحة (مثلًا محتاجة تسجيل دخول)، بتسألك تكتب النطاقات المسموحة بنفسك.
4. بعد كده بتسألك على **الهدف**.

بعد كده:

- الهدف اللي برّه النطاقات المسموحة **بيترفض والفحص بيقف** — مش بيكمّل وخلاص.
- كل request بيعدّي على شيك الـ scope، وأي دومين برّه بيتحجب أثناء الفحص.
- الـ handle والبرنامج والـ scope بيتحفظوا في `~/moaaz_hack/scope.json`، فمش هتكتبهم كل مرة.
- اسم البرنامج والـ handle بيظهروا في التقرير.

### اسمك في كل request

بعد الـ setup، الـ handle بتاعك بيتبعت مع **كل** request الأداة بتعملها، عشان أي حد بيبص على اللوجز يعرف مين بيفحص:

- في الـ `User-Agent`: `moaaz_hack/4.0 (bug-bounty researcher: <handle>)`
- وفي هيدر اسمه `X-Researcher: <handle>`

يعني الفحص بيبقى واضح إنه منك انت، مش مجهول. (لو مش كاتب handle، الأداة بتبعت الـ User-Agent العادي بتاعها من غير اسم.)

---

## التقرير

في آخر أي فحص الأداة بتطلع تقرير HTML (بالعربي، RTL، دارك) وبتفتحه في البراوزر لوحدها.

- التقرير فيه: الهدف، الوقت، عدّاد النتائج (عالي / متوسط / منخفض)، وكل نتيجة مقسّمة بالتصنيف مع الـ URL والدليل.
- **التقرير بيتمسح ويتكتب من جديد في كل فحص جديد** — يعني اللي عندك دايمًا آخر فحص، مش أرشيف. لو عايز تحتفظ بنتيجة، انسخ الملف قبل ما تفحص تاني.
- مكانه: أول مكان يقدر يكتب فيه من دول:
  1. `/sdcard/Download/moaaz_report.html` (على أندرويد/Termux)
  2. `~/moaaz_hack/moaaz_report.html`
  3. مجلد الشغل الحالي
  4. `/tmp/moaaz_report.html`

---

## الأدوات الخارجية والبدائل

الأداة بتشتغل من غير أي أداة خارجية، وبتستخدم اللي متسطّب منها لو موجود:

| الأداة | بتتستخدم في | لو مش موجودة |
|--------|--------------|--------------|
| `nmap` | فحص البورتات | فحص بورتات مكتوب بايثون (threaded) بقايمة خدمات معروفة |
| `ffuf` | المسارات المخفية | قايمة مسارات مدمجة في الكود |
| `sqlmap` | تأكيد حقن SQL | فحص error-based + عدّ أعمدة مكتوب بايثون |
| `dalfox` | XSS | اختبار انعكاس مكتوب بايثون |
| `nuclei` | القوالب | محرك قوالب داخلي (مسارات + بصمات ردود) |

يعني: نصّبهم لو عايز تغطية أوسع، ومش لازم لو عايز تشتغل على طول.

---

## شكل المشروع

```
moaaz_hack.py        نقطة الدخول والمنيو
core.py              المشترك: fetch, scope check, identity header, findings, تقرير HTML
install.sh           تثبيت الأمر moaaz_hack
modules/
  ports.py           البورتات (nmap أو الفحص الداخلي)
  web.py             هيدرز، مسارات، robots، زحف، methods، CORS، WAF
  sqli.py            حقن SQL + sqlmap
  xss.py             XSS + dalfox + CSRF
  files.py           LFI، رفع ملفات، باك أب، NoSQL
  idor.py            IDOR، open redirect، SSRF، command injection
  auth.py            باسوردات افتراضية، JWT، كوكيز، تحت الدومينات
  checks.py          محرك القوالب + nuclei
  templates.py       قوالب المسارات والبصمات
  scope.py           قراءة وتخزين وفرض الـ scope + اسم الباحث
  lab.py             سايت مصاب محلي للتدريب
  __init__.py
pages/
  help.txt
```

---

## English

**moaaz_hack** is a modular web pentest toolkit for bug bounty work, written in plain Python 3 with no third-party dependencies.

> ⚠️ **Authorized testing only.** Use it on systems you own or have written permission to test. On bug bounty programs, stay strictly inside the published scope. Anything else may be illegal.

**Install**

```bash
git clone https://github.com/moazmmu988-wq/moaaz_hack.git
cd moaaz_hack
sh install.sh          # symlinks the `moaaz_hack` command
# or just:
python3 moaaz_hack.py
```

**Run**

```bash
moaaz_hack 127.0.0.1:8000
```

**Menu:** 1 full scan · 2 ports · 3 web (headers, paths, robots, crawl, methods, CORS, WAF) · 4 SQL injection · 5 XSS + CSRF · 6 files (LFI, uploads, backups, NoSQL) · 7 IDOR / open redirect / SSRF / command injection · 8 sessions (default creds, JWT, cookies, subdomains) · 9 templates · 10 local vulnerable lab · 11 reopen report · 12 change target · 13 typing speed · 0 exit.

**Scope first.** Before any scan it asks for your bug bounty handle, the program, and the allowed scope (it tries to read the scope from the program page, or you type the domains). Targets outside that scope are refused and the scan stops; out-of-scope requests are blocked while scanning. The scope is saved to `~/moaaz_hack/scope.json`.

**Your identity on every request.** After setup, your handle is sent with every request the tool makes: in the `User-Agent` as `moaaz_hack/4.0 (bug-bounty researcher: <handle>)`, and in an `X-Researcher: <handle>` header. Scans are attributable to you, not anonymous.

**External tools are optional.** It uses `nmap`, `ffuf`, `sqlmap`, `dalfox` and `nuclei` when they are installed, and falls back to its own pure-Python checks when they are not.

**Report.** Every scan writes an HTML report and opens it in the browser. It is overwritten on each new scan (first writable location of `/sdcard/Download/moaaz_report.html`, `~/moaaz_hack/moaaz_report.html`, the current directory, `/tmp/moaaz_report.html`), so copy it if you want to keep it.

---

اتعملت للاستخدام الشخصي في الفحص الأخلاقي. استخدمها بمسؤولية.
