<div dir="rtl">

# RoxiProxy Plugin

مدیریت پروکسی و مسیریابی برنامه‌ها برای Omarchy

در ویجت **RoxiProxy Plugin**، از زبانهٔ **Proxy profiles** یک آدرس وارد کنید، از کلیپ‌بورد ایمپورت کنید یا فایل خروجی JSON را با **Browse…** انتخاب کنید. **Import from Throne** و **Import from v2rayN** پایگاه دادهٔ برنامه را پیدا می‌کنند و پروفایل‌ها را می‌خوانند. اگر محل برنامه پیدا نشود، پنجرهٔ انتخاب پوشه باز می‌شود. پوشهٔ داده یا نصب برنامه را انتخاب کنید. برای Throne فایل throne.db باید در پوشه یا زیرپوشهٔ config باشد. برای v2rayN فایل guiNDB.db باید در پوشه یا زیرپوشهٔ guiConfigs باشد. لینک‌های Share هر دو برنامه هم از طریق **Import clipboard** وارد می‌شوند. بعد از هر ایمپورت، تعداد موارد اضافه‌شده، تکراری و پشتیبانی‌نشده نمایش داده می‌شود.

آدرس‌های SOCKS5، HTTP(S)، SSH، VMess، VLESS، Trojan و قالب SIP002 در Shadowsocks پشتیبانی می‌شوند. VMess و VLESS از TCP، WebSocket و gRPC پشتیبانی می‌کنند. کانفیگ‌های سفارشی Xray و sing-box را به‌صورت outbound مستقل وارد کنید. ایمپورت اشتراک از URL، کلیپ‌بورد و فایل در بخش Add / Import proxies قرار دارد. برای پشتیبان کامل Throne و زنجیره‌های چند outbound از خروجی مستقل پروفایل استفاده کنید. برای SSH باید کلید و host key از قبل در OpenSSH کار کنند. تنظیمات OpenSSH کاربر خوانده می‌شوند و تغییر خودکار host key غیرفعال است.

در زبانهٔ **برنامه‌ها**، برنامهٔ نصب‌شده را پیدا کنید و به فهرست اضافه کنید. سپس برنامه و پروکسی را انتخاب کنید.

- **اجرا با پروکسی** برنامه را یک بار با پروفایل انتخاب‌شده اجرا می‌کند.
- **تنظیم پروکسی پیش‌فرض** یک نسخهٔ کاربری از فایل desktop می‌سازد. اجرای بعدی از لانچر، آیکون برنامه یا عملیات دسکتاپی که از همان desktop ID استفاده می‌کند، قانون ذخیره‌شده را می‌خواند. **پاک کردن پیش‌فرض** فایل قبلی را بازمی‌گرداند.
- **حالت Electron** دو سوییچ پروکسی و غیرفعال‌کردن QUIC را به فرمان می‌افزاید. قبل از آزمون برنامه‌های تک‌نمونه، همهٔ پردازه‌های برنامه را ببندید. برای لانچرهایی که فرمانشان با یک wrapper شروع می‌شود، ترتیب آرگومان‌های Electron باید با آن wrapper سازگار باشد.
- می‌توانید پروکسی یا برنامه را حذف کنید. ابتدا قانون‌های وابسته به پروکسی را پاک کنید.

## هسته‌ها و نصب

زبانهٔ Cores مسیر و نسخهٔ sing-box، Xray و OpenSSH را نمایش می‌دهد. تشخیص در PATH، پوشهٔ داخلی پلاگین و مسیرهای شناخته‌شدهٔ هسته‌های همراه v2rayN انجام می‌شود. Choose executable برای مسیر دلخواه است. Install نصب بسته را در یک ترمینال باز می‌کند تا احراز هویت مدیریتی و بازبینی بسته انجام شود. sing-box از مخازن Omarchy/Arch و xray-bin از AUR نصب می‌شود. پس از پایان ترمینال Refresh core detection را بزنید.

## TUN کل سیستم و قواعد دامنه

در زبانهٔ System routing ابتدا Install TUN support را بزنید. این مرحله بستهٔ سیستمی sing-box و سرویس محدود به TUN پلاگین را نصب می‌کند. پس از پایان ترمینال Refresh را بزنید. یک System proxy انتخاب کنید، حالت Entire system یا Only included destinations را تعیین و Save routing settings را بزنید. Enable TUN با پنجرهٔ polkit دسترسی مدیریتی می‌گیرد و Disable TUN سرویس را متوقف می‌کند. Apply routing تنظیمات ذخیره‌شده را دوباره اعمال می‌کند. این سرویس هنگام نصب خودکار روشن نمی‌شود.

هستهٔ پروفایل، از جمله Xray و SSH، با کاربر عادی اجرا می‌شود. سرویس سیستمی TUN به درگاه SOCKS محلی همان هسته متصل می‌شود. Include و Exclude در مسیر TUN اعمال می‌شوند. برنامه‌ای که خودش مستقیماً به یک پروکسی متصل می‌شود ممکن است مسیر مستقل خودش را داشته باشد.

هر خط از Include یا Exclude می‌تواند دامنه، URL، IP یا CIDR باشد. URL به دامنهٔ کامل تبدیل می‌شود و زیرمسیرهای HTTPS معیار مسیریابی نیستند. اولویت با Include دستی است، سپس Exclude دستی، شبکه‌های محلی و در صورت فعال بودن، قواعد ایران. گزینهٔ ایران، پسوند ir و دامنه‌ها و IPهای Chocolate4U را مستقیم می‌فرستد. Update Iran lists فایل‌های geosite-ir.srs و geoip-ir.srs را از همان منبع sing-box استفاده‌شده در v2rayN دانلود و اعتبارسنجی می‌کند. به‌روزرسانی با دکمهٔ کاربر انجام می‌شود.

منبع قواعد در https://github.com/Chocolate4U/Iran-sing-box-rules و تعریف آن در کد v2rayN در https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Global.cs قرار دارد.

قوانین قدیمی مبتنی بر مسیر فایل اجرایی از Per-app executable rules و Export system configuration همچنان قابل خروجی‌گرفتن هستند. حالت TUN جدید، پروکسی انتخاب‌شدهٔ سیستم و قواعد دامنه را به‌عنوان تنظیمات سرویس اعمال می‌کند.

## گروه‌ها و پایش پروکسی

در هر یک از زبانه‌های Applications و Proxy profiles، گروه‌ها به‌صورت باز و بسته‌شونده نمایش داده می‌شوند. برای جابه‌جایی، برنامه یا پروکسی را روی سربرگ گروه بکشید و رها کنید. Create group گروه جدید می‌سازد. با کلیک روی نام گروه، تنظیمات آن در ستون راست نمایش داده می‌شود. حذف گروه اعضای آن را به Ungrouped منتقل می‌کند.

برای گروه برنامه‌ها، یک پروکسی انتخاب کنید و Set proxy for entire group را بزنید. این قانون بر پیش‌فرض فردی اعضا اولویت دارد و هنگام اضافه‌شدن عضو جدید نیز اعمال می‌شود. با انتقال برنامه به بیرون گروه یا پاک‌کردن قانون گروه، تنظیم فردی آن دوباره اعمال می‌شود. این تنظیم از طریق لانچرهای مدیریت‌شده اجرا می‌شود. برای برنامه‌هایی که مسیر اجرایی مسیریابی سیستمی دارند، خروجی کانفیگ سیستم نیز پروکسی گروه را در نظر می‌گیرد و باید دوباره روی سرویس اعمال شود.

در Add / Import proxies، آدرس اشتراک را در Subscription URL وارد کنید. Import clipboard هم آدرس اشتراک را تشخیص می‌دهد. لینک اشتراک، گروه اختصاصی می‌سازد و Refresh subscription آن را به‌روز می‌کند. فرمت‌های فهرست لینک اشتراک، Base64 و outbound JSON پشتیبانی می‌شوند. لینک‌های VLESS با `encryption` فعال به پروفایل Xray تبدیل می‌شوند و برای اجرا به هستهٔ Xray نیاز دارند؛ باقی لینک‌های پشتیبانی‌شده همچنان برای sing-box وارد می‌شوند. پروفایل‌های یکسان شناسهٔ قبلی خود را نگه می‌دارند. موارد حذف‌شده از اشتراک به Ungrouped منتقل می‌شوند تا تنظیمات وابسته همچنان قابل‌دسترسی باشند. کپی‌کردن بدنهٔ چندپروفایلی اشتراک نیز گروه Clipboard import می‌سازد.

در Overview پروکسی، Check now یک درخواست HTTPS به https://www.gstatic.com/generate_204 از داخل پروکسی ارسال می‌کند. Heartbeat این بررسی را هر ۱۰ ثانیه و فقط هنگام باز بودن زبانهٔ پروکسی‌ها تکرار می‌کند. ممکن است برای بررسی، هستهٔ محلی پروکسی راه‌اندازی شود. نمودار، توزیع زمان پاسخ آخرین ۳۰ بررسی موفق را نشان می‌دهد و تعداد بررسی‌های ناموفق جداگانه نمایش داده می‌شود. تاریخچه برای هر پروکسی در حافظهٔ پوسته نگهداری می‌شود و با راه‌اندازی مجدد پوسته پاک می‌شود. Show configuration کانفیگ کامل را برای مشاهده نمایش می‌دهد.

در صفحهٔ هر برنامه، **Check application route** مقصدهای ثابت همان برنامه را از مسیر مؤثر آن بررسی می‌کند. ChatGPT از api.openai.com و auth.openai.com، و Antigravity از antigravity.google، cloudcode-pa.googleapis.com و accounts.google.com استفاده می‌کنند. پاسخ‌های HTTP مثل 401 یا 404 در صورتی که TLS معتبر باشد، به‌عنوان پاسخ واقعی سرور و نشانهٔ دسترسی شبکه ثبت می‌شوند؛ این بررسی احراز هویت یا مجوز حساب را آزمایش نمی‌کند. برای App Proxy، همان پورت و پروتکل مؤثر برنامه استفاده می‌شود. برای Follow System یا برنامهٔ بدون قانون فردی، Whole Device باید فعال باشد و افزایش شمارندهٔ ترافیک omapp0 نیز مشاهده شود؛ این شمارندهٔ مشترک، مسیر هیچ درخواست خاصی را اثبات نمی‌کند. قواعد Include/Exclude خارج از پوشش، نتیجهٔ موفق نمی‌سازند. نتیجهٔ آخر هر برنامه با اطلاعات محدود و بدون بدنهٔ پاسخ یا اعتبارنامه در application-probe-history.json ذخیره می‌شود. Telegram Desktop فعلاً probe بومی MTProto ندارد؛ تست HTTPS وب‌سایت تلگرام جایگزین تست دیتاسنترهای MTProto نیست.

</div>

## Native Rust Core (development)

The Core tab uses the native QML bridge to run the plugin-relative bin/roxiproxy-bootstrap status command. No shell or Python is used by this tab. The binary must be supplied by verified packaging (not included in this source-only checkout). Other tabs retain the legacy backend until Rust domain parity. See ../docs/NATIVE_QML_BRIDGE.md.

RP-03.02: the Core tab checks the pinned release via status --bundle, shows a verified offline bundle or eligible online fallback, and requires explicit confirmation before invoking install. See ../docs/NATIVE_INSTALL_CONSENT.md.

RP-03.03: the Core tab streams real Bootstrap installation phases and refreshes verified status on exit. Closing the panel does not cancel the operation; avoid exiting or reloading the shell during installation. See ../docs/NATIVE_INSTALL_PROGRESS.md.
