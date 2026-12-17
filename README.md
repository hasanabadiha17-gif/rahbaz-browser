# راه‌باز نسخه ۱.۳
این پروژه یک وب‌اپ فارسی با طراحی داخلی (CSS داخل خود index.html) دارد؛ بنابراین به فایل CSS جداگانه وابسته نیست و خطای مسیر style.css باعث نمایش HTML خام نمی‌شود.

## Render
- مخزن GitHub باید محتویات ZIP را مستقیماً در ریشه داشته باشد: `package.json`, `server.js`, `render.yaml`, `public/index.html`
- Build: `npm install`
- Start: `npm start`
- در Environment مقدار `ACCESS_PASSWORD` را تعریف کن.
- پس از deploy مسیر `/healthz` باید `{"status":"ok"}` برگرداند.

این نسخه شامل ظاهر و ورود است؛ موتور پروکسی هنوز پیاده‌سازی نشده است.
