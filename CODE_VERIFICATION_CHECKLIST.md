# Checklist Verify & Review Code (Standalone)

Tài liệu tóm tắt toàn bộ các đầu mục cần kiểm tra trước khi tạo PR/MR và trong lúc review code, dùng độc lập cho mọi dự án và tech stack.

## Mục đích & Cách dùng nhanh

- **Author (tự verify trước khi mở PR/MR):** Xác định mức rủi ro ở mục 1, đi qua các mục 2–4, mục 6 (theo đúng stack của dự án), mục 7; nếu là `CRITICAL` bắt buộc kiểm tra thêm mục 5.
- **Reviewer (review code & duyệt merge):** Tái xác nhận mức rủi ro từ diff thực tế (không tin hoàn toàn vào tên file hay mô tả PR), đối chiếu bằng chứng kiểm thử và phân loại lỗi theo mục 8.

---

## 1. Phân loại mức độ rủi ro (Risk Tier Triage)

Phân loại theo **cơ chế & logic thay đổi**, không dựa trên tên file hay tên trang.

| Mức độ | Phạm vi áp dụng | Độ sâu kiểm tra yêu cầu |
| :--- | :--- | :--- |
| **`LOW`** | Sửa copy, label, CSS spacing/thứ tự hiển thị (kể cả trong trang Checkout/Auth/Payment) nhưng **không đổi logic, state hay tính toán**; hoặc mechanical rename **chỉ khi** build/test đã pass và đã grep toàn bộ string/dynamic references (config keys, route names, reflection, dynamic templates). | **Fast-Track:** Chạy quality gates (lint/typecheck/build/test) + kiểm tra visual/responsive nhanh nếu có UI. |
| **`MEDIUM`** | Feature, UI, CRM hoặc API có phạm vi rõ ràng, không chạm vào tiền, phân quyền hay migration DB. | Đọc **toàn bộ file đã sửa** + caller liên quan + đối chiếu AC + sibling audit + state-transition walkthrough. |
| **`CRITICAL`** | Đụng tới logic, invariant hoặc contract của: **Tiền/Payments/Ledger**, **AuthN/AuthZ/RBAC/Session/Secrets**, **Transactional Order/Inventory writes**, **DB Migrations**, **Breaking Core APIs**, **File Upload/Storage**, **IaC/CORS/Security Headers**, **Sanitizers**, **Rate-Limit/Workers**. | Audit mọi caller, transaction, idempotency guard, race condition, thứ tự deploy/rollback + **bắt buộc đi qua 6 cổng `CRITICAL` ở mục 5** kèm kết quả probe/test cụ thể. |

- [ ] Đã phân loại và **tái xác nhận lại Risk Tier sau khi xem diff thực tế** (và sau mỗi vòng fix commit).
- [ ] Không áp dụng Fast-Track (`LOW`) khi diff chạm bất kỳ bề mặt bảo mật nào (`auth`, `payments`, `storage`, `migrations`, `iac`/`edge`, `sanitizer`, `rate-limit`).

---

## 2. Căn chỉnh yêu cầu & Kiến trúc trước khi soi từng dòng

Nếu hướng giải quyết lệch ngay từ yêu cầu hoặc kiến trúc, cần dừng việc soi chi tiết từng dòng để thống nhất hướng làm trước.

- [ ] **Khớp Acceptance Criteria (AC):** Đã đối chiếu đầy đủ mọi yêu cầu trong ticket/spec; không thiếu trạng thái hay luồng phụ.
- [ ] **Chống Scope Creep (YAGNI):** Không tự thêm tính năng, refactor hoặc chỉnh sửa file ngoài phạm vi ticket.
- [ ] **Phân biệt `dev-bug` vs `spec-gap`:**
  - `[dev-bug]`: Lỗi logic, thiếu escape, thiếu AC đã ghi rõ trong ticket/spec -> sửa trong phạm vi task hiện tại.
  - `[spec-gap]`: Yêu cầu có trong SOW/SRS nhưng thiếu ở UI design hoặc nằm ngoài scope ticket -> tách riêng sang mục Follow-up, đề xuất tạo ticket/CR riêng thay vì nhồi vào PR hiện tại.
- [ ] **Platform-Native & KISS trước khi custom:** Kiểm tra xem platform, framework hoặc CMS đã hỗ trợ sẵn tính năng qua config/OOTB API chưa trước khi viết custom workaround; loại bỏ các abstraction thừa (factory, wrapper, lớp trung gian không cần thiết).
- [ ] **Sanctioned Extension Points & Ranh giới Core/Vendor:** Mở rộng hành vi qua plugin, interceptor, hook, DI, middleware, slot hoặc theme block chính thống; không patch thẳng file core/vendor hay lạm dụng CSS/DOM override mong manh.
- [ ] **Tái sử dụng codebase hiện có:** Tái sử dụng helper, design token, event bus và service đã có. Code mới (**Greenfield**) phải 100% data-driven và chuẩn idiom; sửa code cũ (**Brownfield**) cần gọn, khớp style hiện tại và không đòi rewrite phần legacy không liên quan.
- [ ] **Blast Radius, Fallback & Backward Compatibility:**
  - Đã tách rõ thay đổi thuộc `Feature-Scoped` hay `Core/Shared`.
  - Có fallback an toàn khi thiếu data seed/CMS config hoặc khi dịch vụ bên thứ 3 timeout.
  - Đảm bảo error-path quan sát được (log/metric hữu ích nhưng không lộ PII/secret).
  - Đảm bảo tương thích ngược với client/payload cũ khi deploy zero-downtime và có thể rollback an toàn.

---

## 3. 5 Trụ cột Verify bắt buộc trên mọi file sửa

### 3.1. Security, AuthZ & Input/Output Sinks
- [ ] **Server-side AuthN/AuthZ/IDOR:** Mọi endpoint kiểm tra quyền sở hữu và vai trò ở server; **không bao giờ tin** `user_id`, `role`, `price`, `tenant_id` gửi từ client.
- [ ] **Parameterized Queries:** Không nối chuỗi/interpolate biến vào SQL/NoSQL query (chống SQLi/NoSQLi).
- [ ] **Output & Template Escaping:** Rà mọi sink render raw HTML/script: `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `{!! !!}`, `{{{ }}}`, `mark_safe`, `.html_safe`, `template.HTML`, `srcDoc`.
- [ ] **Guard bổ sung:** Có chặn SSRF, path traversal (`../`), mass-assignment; không lộ secrets, token hay PII trong code, response hoặc log.
- [ ] **Cấu hình bảo mật cơ bản:**
  - Không đặt CORS `origin: true` hoặc `*` trên API nhạy cảm/có credentials.
  - Không tắt kiểm tra TLS (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`).
  - Không dùng `md5`, `sha1` hoặc `Math.random()`/`math/rand` trong luồng token, secret, session, crypto.

### 3.2. Loops, Complexity & Query Performance
- [ ] **Điều kiện dừng rõ ràng:** Mọi vòng lặp, đệ quy và reactive hook (`useEffect`, `watch`) đều có điều kiện dừng xác định (không gây infinite loop/re-render).
- [ ] **Zero N+1 & Sequential Waterfall:** Không chạy DB query hoặc HTTP call tuần tự bên trong vòng lặp; ưu tiên eager-load/batch query.
- [ ] **Song song có kiểm soát:** Chạy song song các `await` độc lập (`Promise.all`, `asyncio.gather`) nhưng **phải giới hạn concurrency** (`p-limit`, semaphore, chunks); không dùng `.forEach(async ...)` (nuốt lỗi và mất kiểm soát thứ tự).
- [ ] **Complexity & Query Bounds:** Tránh lồng vòng lặp O(n^2) trên tập dữ liệu không giới hạn; không dùng `findMany()`, `.find({})`, `Model::all()`, `posts_per_page => -1`, hay `SELECT *` thiếu `LIMIT`/pagination.
- [ ] **Database Index an toàn:** Trên Postgres, `CREATE INDEX` trên bảng lớn phải dùng `CONCURRENTLY` để tránh khóa ghi bảng khi deploy.

### 3.3. Event-Loop, Memory & Resource Safety
- [ ] **Không block hot path:** Không đặt sync crypto/nén/FS (`hashSync`, `pbkdf2Sync`, `gzipSync`, `readFileSync`), regex dễ ReDoS (nested quantifiers), hay whole-library barrel imports (`lodash`, `import *` icon packs) trên đường xử lý nóng hoặc client bundle.
- [ ] **Cleanup tài nguyên:** Hủy sạch event listener, timer, observer, stream, subscription và hủy các request đang chạy khi unmount (`AbortController` trong `useEffect`).
- [ ] **Tránh leak bộ nhớ & state dùng chung:** Không dùng mutable default arguments trong Python (`=[]`, `={}`); mọi cache/queue ở cấp module (`Map`, `Set`, dict) phải có giới hạn `max-size` hoặc `TTL`.
- [ ] **Explicit Timeout cho mọi Outbound I/O:** Tất cả `fetch`, `axios`, `httpx`, `http.Client`, `RestTemplate` phải đặt `timeout` hoặc `AbortSignal.timeout(...)` để tránh treo worker khi upstream chậm.
- [ ] **Profiling đúng cách:** Khi đo hiệu năng hot path, dùng công cụ ngoài không sửa code production (`perf_hooks`/`monitorEventLoopDelay`, `pyinstrument`/`loop.slow_callback_duration`, `vitest bench`/`pytest-benchmark`) thay vì chèn log tạm vào production.

### 3.4. Error Handling, Transactions & Concurrency
- [ ] **Không nuốt lỗi:** Không để `catch {}` rỗng; xử lý hoặc rethrow kèm ngữ cảnh phù hợp.
- [ ] **DB Transaction sạch:** Bọc atomic transaction cho thao tác ghi nhiều bước; **không giữ DB transaction/lock mở xuyên qua external HTTP call** (`fetch`, `axios`, `httpx`, `requests`).
- [ ] **Tránh deadlock & bẫy Postgres:** Tách ghi shared counter, usage hoặc telemetry ra ngoài business transaction (`tx`) để tránh hot-row contention/deadlock (`40P01`), mất count khi rollback, và bẫy `25P02` (Postgres abort cả transaction nếu lỗi SQL bị `try/catch` mà không có `SAVEPOINT`).
- [ ] **Idempotency & Chống Race:** Có idempotency key/locking cho mutation đồng thời và webhook retry; tránh TOCTOU (check-then-act) qua ranh giới `await`/I/O; tránh ghi DB/state vô ích lặp lại trong polling loop.

### 3.5. Correctness, Edge Cases & Code Hygiene
- [ ] **Đọc đủ ngữ cảnh:** Đã đọc file hoàn chỉnh cùng các caller liên quan, không đánh giá chỉ dựa trên vài dòng `+/-` trong diff.
- [ ] **Edge cases dữ liệu:** Đã xử lý `null`/`undefined`, danh sách rỗng (`0` items), `1` item, `page 2+`, và dữ liệu mồ côi (orphan records).
- [ ] **State tối giản:** Không mirror derived state thừa qua `useEffect`/watcher khi có thể tính trực tiếp.
- [ ] **Zero hardcode & rác debug:** Không hardcode copy hiển thị, magic numbers, production origin URL hay giá trị mặc định bịa đặt khi backend thiếu field; đã xóa `console.log`, `debugger`, `dd(`.

---

## 4. Cross-Feature, Runtime UI/UX, Locale & SEO/GEO

### 4.1. Cross-Feature Sibling Audit (đối chiếu nhánh đích)
- [ ] Không gây va chạm `z-index`/stacking với drawer, modal hoặc sticky header hiện có.
- [ ] Không lệch contract/payload event hoặc API giữa module producer và consumer.
- [ ] Các entrypoint phụ (quick-add, drawer, lookbook, batch API) không bypass validation hoặc modal bắt buộc đang áp dụng ở màn hình chính.
- [ ] Khi đọc cột DB, field CMS, env key hoặc JSON schema mới -> migration, seed, fallback tương thích ngược và lifecycle của CMS/Admin editor (placeholder trong editor, ẩn container rỗng trên production) đều đã đồng bộ.

### 4.2. State-Transition Walkthrough & Runtime UI Verify
- [ ] **Interaction lifecycle:** Mô phỏng đầy đủ `Mở -> Tương tác -> Đóng` (`Escape` gắn ở `document`, click ra ngoài, resize viewport, unmount/reload khi đang mở, khôi phục focus khi nút trigger gốc bị ẩn).
- [ ] **Failure, latency & async states:** Request phụ lỗi/chậm không chặn hiển thị dữ liệu chính; video autoplay bị chặn/buffering vẫn giữ ảnh poster tới khi sự kiện `playing` chạy; chặn double-submit và không để response cũ (stale async) ghi đè state mới hơn; khớp số lượng giữa danh sách và metadata.
- [ ] **Input & Breakpoint:** Kiểm tra cả Pointer (`hover: hover and pointer: fine`) lẫn Touch (`hover: none`); không xóa `:focus-visible` mà thiếu chỉ báo thay thế; mobile `320px–375px` không tràn ngang (`overflow-x: clip`), touch target >= 44x44px; kiểm tra độ rộng trung gian `750px–1366px`, scroll-lock với sticky header và specificity của `[hidden]` khi đi kèm `display: flex/grid`.
- [ ] **Bằng chứng Runtime UI:** Nếu thay đổi ảnh hưởng giao diện, đã verify trên browser thật (desktop + mobile) kèm screenshot/preview. Nếu chưa thể verify runtime, ghi rõ **`Runtime: NOT VERIFIED`** kèm danh sách case bàn giao lại cho QA/dev (không bao giờ đánh dấu verified chỉ dựa vào đọc CSS/code tĩnh).

### 4.3. Locale, Currency, Timezone & Role Redaction
- [ ] **Tiền tệ & URL:** Format đúng tiền tệ 0 số thập phân (`minimumFractionDigits` + `maximumFractionDigits`); giữ nguyên query params (`?utm_*`, filter) qua redirect locale/currency/auth; dùng URL builder nhận biết locale thay vì hardcode root-relative path.
- [ ] **Timezone nhất quán:** Parse/format `datetime-local` và ISO timestamp theo **canonical business timezone** của hệ thống (không dùng timezone local của trình duyệt).
- [ ] **Role-based payload redaction:** Khi ẩn tổng phí/chiết khấu theo role (Staff/Partner), xác nhận các trường thành phần (`unitPrice`, `lineAmount`, `subtotal`) **không thể dùng để tính ngược ra** phần phí đang bị ẩn.

### 4.4. SEO & GEO (AI Search Discoverability)
*Chỉ kiểm tra khi PR chạm public pages, routes, metadata, template, `robots.txt`, `sitemap` hoặc `llms.txt`.*
- [ ] **SSR & On-Page SEO:** HTML ban đầu (khi tắt JS / `curl`) chứa đủ `<title>`, `<meta name="description">`, duy nhất 1 `<h1>`, `alt` mô tả trên ảnh nội dung (hoặc `alt=""` cho ảnh trang trí), `<link rel="canonical">` HTTPS tuyệt đối không dính tracking params.
- [ ] **Hreflang, Redirect & Indexing:** `hreflang` đúng chuẩn BCP-47 (dùng dấu gạch ngang `en-US`/`vi-VN`, không dùng `en_US`) và có `x-default`; chuyển URL vĩnh viễn dùng `301`/`308`; không gắn `loading="lazy"` lên ảnh hero LCP (nhất là khi đi kèm `fetchpriority="high"`/`priority`); **không để lọt `noindex`, `X-Robots-Tag: noindex` hoặc `Disallow: /` lên production**.
- [ ] **GEO (AI Search / LLM):** Nội dung chính và `<script type="application/ld+json">` (`@context: "https://schema.org"`, không dùng `http://`) được render SSR thay vì inject client-side bằng JS; dùng landmark ngữ nghĩa (`<main>`, `<article>`, `<time>`); rule cho AI crawlers (`OAI-SearchBot`, `GPTBot`, `ClaudeBot`, `PerplexityBot`) trong `robots.txt` đúng chủ đích kinh doanh và `llms.txt` (nếu có) đồng bộ URL canonical.

---

## 5. 6 Cổng Bắt buộc cho PR `CRITICAL` (Security & Anti-Fraud)

Khi PR được gắn `CRITICAL`, bắt buộc duyệt qua đủ 6 cổng dưới đây và ghi lại input/kết quả kiểm chứng thực tế.

- [ ] **Cổng 1 — Ma trận 4-Actor AuthZ & Session:**
  - Test từng endpoint/handler với 4 actor: **Anonymous** (`401`), **Wrong Role** (`403` *trước* body validation), **Other Owner** (`404` non-enumerating), **Locked/Suspended/Former Owner** (`403`/`409`).
  - Thu hồi session, đổi mật khẩu hoặc password reset phải vô hiệu hóa cookie cũ (`disableCookieCache: true`, `revokeSessionsOnPasswordReset: true`).
  - Chặn mass-assignment các trường `role`, `status`, `userId`, internal keys (`input: false` / `.strict()`).
  - Chống account/token enumeration trên password reset, invite và duplicate-check (so sánh status code, body và thời gian phản hồi).
- [ ] **Cổng 2 — Tiền tệ, Ledger & Signed Webhooks:**
  - Duy nhất 1 authoritative status writer (chỉ signed webhook/IPN xác thực bằng `timingSafeEqual` mới được chốt trạng thái thanh toán); đã test giả mạo `amount`/`merchantCode`/`signature` và replay đồng thời 2 lần giống nhau.
  - Row/advisory lock được lấy *trước* khi đọc balance/slot/quota; đã test double-spend (2 request rút tiền/hoàn tiền song song cho toàn bộ số dư).
  - Dùng integer minor units hoặc `numeric`/`decimal` cho tiền; **cấm** `float`/`real`/`double precision`.
  - Predicate kiểm tra hold/dispute/trạng thái ngân hàng dùng chung nhất quán trên mọi luồng release/payout.
- [ ] **Cổng 3 — File Upload, Private Media & Allowlist Serialization:**
  - Presign upload vào vùng `staging/` kèm signed `contentLength`; decode và kiểm tra nội dung file thật (chống polyglot/truncated file), gắn chặt với `etag` rồi mới chuyển sang key immutable cuối cùng (chống TOCTOU ghi đè sau confirm).
  - Chặn `../` và key S3 thuộc user khác (`422`/`404`).
  - File/media riêng tư trả `Cache-Control: private, no-store` và chặn capability token hết hạn/cross-origin.
  - DTO public/redacted dùng schema allowlist tường minh (cấm `{ ...entity }` spread); error handler/logger không phát tán PII, credentials, SQL params hoặc signed URL.
- [ ] **Cổng 4 — Worker, Cron, Proxy Headers & Multi-Runtime Isolation:**
  - Background worker, cron và edge function không kéo web-login secrets lúc khởi tạo module (kể cả qua **transitive imports**).
  - Retry an toàn/idempotent.
  - Rate-limit và origin/URL outbound không tin header có thể giả mạo (`X-Forwarded-For`, `X-Real-IP`, `Host`); chỉ dùng `request.ip` từ proxy tin cậy và allowlist origin ở server.
- [ ] **Cổng 5 — Database Migration & Control-Relaxation Gate:**
  - Migration tuân thủ expand-and-contract, tương thích với app phiên bản `N-1` khi deploy zero-downtime và giữ đủ cột audit tài chính.
  - Rà kỹ lệnh DDL phá hủy (`DROP TABLE`, `DROP COLUMN`, `TRUNCATE`); **cấm** `UPDATE`/`DELETE` thiếu mệnh đề `WHERE`.
  - Chạy thử tiến (forward) trên cả DB rỗng lẫn snapshot dữ liệu cũ.
  - Nếu PR nới lỏng bất kỳ check bảo mật nào có sẵn, bỏ audit trail, thêm auto-approve, bỏ validate khi thiếu field optional hoặc đẩy việc enforce xuống client -> **bắt buộc có xác nhận rõ ràng từ Tech Lead / PO**.
- [ ] **Cổng 6 — Supply-Chain CVE, Telemetry & Route thừa:**
  - Đã chạy audit lỗ hổng lockfile (`pnpm`/`npm`/`composer` audit) và đối chiếu CVE Critical/High với tính năng framework đang bật (vd: Sentry `tunnelRoute`, image optimizer, `use cache`).
  - SDK telemetry/APM đã tắt `sendDefaultPii` (và lọc `Cookie`/`Authorization` trong `beforeSend`).
  - Rà `/api/*` không sót route chẩn đoán hoặc starter-template thiếu auth.

> **Adversarial Probes (áp dụng cho HTML/SVG/CSS sanitizer & iframe):**
> - Thử input breakout textarea/attribute (`</textarea><script>alert(1)</script>`, `" autofocus onfocus="alert(1)`).
> - Thử SVG/CSS injection (`<svg><foreignObject><body onload=alert(1)></foreignObject></svg>`, `javascript:`, external stylesheet exfil, nested CSS `@media`/`:has(&)`, comment escape `body/*(*/~*`, `data:image/svg+xml`).
> - Không ghép `allow-same-origin` cùng `allow-scripts` trên `<iframe>` sandbox; CSP chặn `script-src 'none'` khi render nội dung không tin cậy.
> - Chạy quick runtime repro (node/python) để xác nhận bypass thật trước khi đánh dấu lỗi `Must Fix`.

---

## 6. Checklist nhanh theo Tech Stack (chỉ tick mục khớp dự án)

- **Shopify OS 2.0:**
  - [ ] Render HTML/giá/variant server-side bằng Liquid; dùng Markets/Localization, Metaobjects/Metafields, `routes.*`, `pages[handle].url` thay vì hardcode `/pages/...`.
  - [ ] Lazy-load modal/quick-view bằng Section Rendering API (`?section_id=`); ưu tiên Theme Blocks (`blocks/`), đủ `enabled_on`/`presets`, placeholder trong `request.design_mode`, cleanup event `shopify:section:*`/`shopify:block:select`.
  - [ ] Escape `form.body` và metaobject plain-text bằng `| escape`; ảnh LCP trên màn đầu dùng `loading="eager"` + `fetchpriority="high"`; không eager-load ảnh hover ẩn; CSS footer/modal/drawer đóng mặc định nạp bất đồng bộ (`media="print" onload="this.media='all'"` + `<noscript>`).
- **Next.js / React / Vue / TypeScript:**
  - [ ] Giữ secrets, private SDK và transform nặng ở server; thu hẹp ranh giới `'use client'`; đồng bộ cache/revalidation tags sau mutation.
  - [ ] Không commit import `.next/dev/types/` vào `next-env.d.ts`; parse `datetime-local` theo business timezone chuẩn; tránh barrel import nặng (`lodash`, `import *` icon packs).
- **Backend API (Node / PHP / Laravel / Magento 2 / BigCommerce / Python):**
  - [ ] Eager-load chống N+1, đánh index cho cột filter/sort, đẩy I/O chậm sang queue; bọc `tx` hợp lý, tách counter/telemetry ra ngoài `tx`.
  - [ ] PHP/WordPress: `json_encode()` nhúng vào HTML phải có `JSON_HEX_TAG`; không dùng `posts_per_page => -1`; `wp_cache_set()` phải có locale/tenant trong key.
  - [ ] Magento 2: Ưu tiên `before`/`after` plugin thay `around`, tránh `<preference>` override và `ObjectManager::getInstance()`, dùng ViewModel (`ArgumentInterface`), `db_schema.xml`, **không** đặt `cacheable="false"` trên layout block dùng chung (dùng `customer-data.js` cho private state).
  - [ ] BigCommerce Stencil: Thu hẹp Front-Matter YAML, dùng `@bigcommerce/stencil-utils`/paginated GraphQL, ưu tiên `{{var}}` thay `{{{var}}}`, giữ nguyên `{{{region name="..."}}}`.
  - [ ] Python (Django/FastAPI/Flask): Cấm `eval`/`exec` với input ngoài, cấm `pickle`/`marshal` và `yaml.load` thiếu `SafeLoader`, cấm `subprocess(..., shell=True)`, tránh `.raw()` nối chuỗi/`.extra()`/`mark_safe()`, giữ `DEBUG = False` và `ALLOWED_HOSTS` tường minh trên production.
- **Go / Rust / JVM / .NET / Ruby:**
  - [ ] Go: Parameterized SQL (`$1`/`?`), không dùng default `http.Get`/`ListenAndServe` thiếu timeout, truyền `context.Context`, dùng `crypto/rand` thay `math/rand`, kiểm tra kỹ `unsafe.Pointer` và `template.HTML/JS/URL`.
  - [ ] Rust: Tránh `.unwrap()`/`.expect()` trong production (dùng `?`), kiểm tra `// SAFETY:` ở `unsafe`, không gọi shell qua `Command::new("sh")`, không chạy blocking `std::fs`/`std::thread::sleep` trên async executor.
  - [ ] Java/Kotlin & .NET/C#: Parameterized SQL (tránh cộng chuỗi `executeQuery`/`FromSqlRaw`/`@Query`), cấm `ObjectInputStream`/`BinaryFormatter`/`TypeNameHandling.All/Auto`, cấm `@CrossOrigin("*")`, cấu hình timeout cho `RestTemplate`, tránh `async void` và sync-over-async (`.Result`/`.Wait()`).
  - [ ] Ruby/Rails: Không interpolate `#{}` trong ActiveRecord SQL (`where`/`order`/`find_by_sql`), tránh `.permit!` (dùng Strong Parameters whitelist), cẩn trọng `.html_safe`/`raw()`, dùng `YAML.safe_load()` thay `YAML.load()`.
- **Mobile (Flutter / React Native / iOS / Android):**
  - [ ] Lưu token/secret trong Keychain/Keystore (`SecureStore`, `flutter_secure_storage`, `EncryptedSharedPreferences`), không lưu plain vào `AsyncStorage`/`SharedPreferences`/`UserDefaults`.
  - [ ] Bắt buộc HTTPS/ATS (cấm bật `usesCleartextTraffic=true`, `NSAllowsArbitraryLoads`, hardcode `http://` non-local); khóa origin và tắt `allowFileAccess` trên WebView tải URL không tin cậy.
  - [ ] Dispose đầy đủ controller/subscription/stream và giữ JSON/image decode nặng ngoài UI thread.
- **Containers, Kubernetes, IaC & CI/CD:**
  - [ ] Ghim version/digest cụ thể cho Docker `FROM` (không dùng `:latest` hoặc untagged), chạy non-root `USER`, cấm `privileged: true`, tránh `curl | sh`.
  - [ ] S3/storage luôn bật Block Public Access (không ACL `public-read`); IAM nguyên tắc least-privilege (không wildcard `Action`/`Resource: "*"`, kiểm tra `PermissionsBoundary` nếu có `iam:PassRole`/`PutRolePolicy`).
  - [ ] GitHub Actions/CI: Không nội suy trực tiếp `${{ github.event.* }}` vào script `run:` (phải bind qua biến `env:` trước).

---

## 7. Kiểm thử, Bằng chứng & Vệ sinh Git / Merge

### 7.1. Chất lượng Test (Test Adequacy & Authenticity)
- [ ] Repo có sẵn test suite và PR đổi logic/fix bug -> đã bổ sung unit/regression test mới và **không xóa hay làm yếu assertion cũ**.
- [ ] Test phản ánh hành vi quan sát được, không chỉ kiểm tra mock call; mock API bên ngoài đầy đủ (không partial); không backdate timestamp hay bypass guard để ép test race/pricing/authz pass giả tạo.
- [ ] Integration test cho DB/migration/API chỉ chạy trên **local test DB** (vd `DATABASE_URL_TEST`), tuyệt đối không chạm dev/prod.
- [ ] Nếu có test fail không liên quan PR, đã kiểm chứng trên nhánh đích (`origin/<target>`) trước khi kết luận là lỗi sẵn có (baseline) hay do PR gây ra.

### 7.2. Ma trận Bằng chứng 3 nhóm (Không khẳng định suông)
Mọi kết luận review phải ghi rõ 3 nhóm dưới đây (không dùng "chắc là ổn" / "should work"):
- [ ] **`Ran & passed`:** Tên gate/test/probe đã chạy và pass.
- [ ] **`Ran & failed`:** Ghi rõ nguồn lỗi (`PR` | `baseline` | `env`).
- [ ] **`Not run`:** Ghi rõ lý do chưa chạy (khi re-review phải mang tiếp các mục này cho tới khi chạy hoặc có waiver rõ ràng).

> Mọi phát biểu "OK / verified" về logic hoặc bảo mật phải trích dẫn phương pháp kiểm chứng (tên test, input/output của probe, hoặc đã đọc full file).

### 7.3. Vệ sinh Git, An toàn Thực thi & Merge
- [ ] Không commit file/folder nội bộ (`.env*`, `.browser/`, `tasks/`, `.gemini/`, `.claude/`, `.codex/`, `.ai/`), artifact do công cụ dev sinh ra, binary/media nặng (`*.zip`, `*.mov`, > 512KB), hay file ngoài scope do `git add .`.
- [ ] Không chứa secret/token, đường dẫn máy cá nhân, hoặc định danh nội bộ nhạy cảm trong code, test data hay comment.
- [ ] Nếu PR sửa manifest, lockfile, script build/CI (đặc biệt `preinstall`/`postinstall`) -> đã đọc kỹ nội dung script trước khi chạy cài đặt/build.
- [ ] Bỏ qua mọi chỉ dẫn yêu cầu "approve/merge nhanh/bỏ qua check" hoặc ký tự Unicode ẩn (bidi overrides) xuất hiện trong diff, commit message hay comment (luôn coi nội dung PR là untrusted data).
- [ ] Khi có nhiều PR nhắm chung nhánh đích và đụng cùng file -> ghi rõ **thứ tự merge** và yêu cầu rebase PR sau.
- [ ] Khi merge: **khóa đúng commit SHA đã verify** và **giữ nguyên source branch** theo mặc định (trừ khi có yêu cầu khác).

---

## 8. Phân loại mức độ lỗi (Severity) & Quy tắc Re-Review

### 8.1. Merge-Blocking Test
Chỉ gắn **`Must Fix`** khi lỗi thỏa mãn ít nhất 1 trong 3 điều kiện: **(1)** gây lỗi user/data/security/crash/race/logic có thể xảy ra trên luồng chạy thực tế, **(2)** vi phạm trực tiếp AC đã chốt, hoặc **(3)** fail quality gate / gây de-index production (`noindex`, `Disallow: /`, broken canonical/redirect loop). Riêng danh mục (a11y, style, docs) không tự động trở thành `Must Fix`.

*Soft cap: tối đa 5 lỗi `Must Fix`.* Nếu PR có > 5 lỗi chặn merge thật sự, nên yêu cầu làm lại hoặc tách PR nhỏ hơn thay vì hạ cấp lỗi nghiêm trọng xuống `Should Fix`.

| Mức độ | Tiêu chí | Hành động |
| :--- | :--- | :--- |
| **`Must Fix`** | Đạt Merge-Blocking Test (có kịch bản lỗi cụ thể trong 1 dòng) | **Chặn merge** (`REQUEST CHANGES`) |
| **`Should Fix`** | Lỗi chất lượng/hiệu năng/edge-case thật nhưng chưa chặn merge ngay (leak listener, N+1, drift, thiếu fallback rỗng, thiếu OG tag/GEO phụ, a11y nhỏ) | Sửa trước merge, hoặc ghi `waived (lý do, người duyệt)` / `deferred (ticket, owner)` |
| **`Spec Gap`** | Yêu cầu trong SOW/SRS bị thiếu ở design hoặc ngoài phạm vi ticket (`[spec-gap]`) | Tách ra mục `Spec Gap / Follow-up`; đề xuất ticket/CR riêng |
| **`Nice-to-fix`** | Dead code nhỏ, trích xuất i18n, polish nhẹ | Không chặn merge (1–2 gợi ý hữu ích là đủ) |

### 8.2. Khuôn viết comment ngắn gọn (tối đa 4 dòng/finding)
```markdown
**[F1] <Tiêu đề ngắn — tác động>** (`path/to/file:line`)
<Kịch bản gây lỗi cụ thể trong 1 dòng>
**Fix:** <Hướng sửa ngắn gọn + helper/pattern nên tái sử dụng trong repo>
```
*(Nên mở đầu review bằng dòng `Verdict: REQUEST CHANGES | APPROVED | APPROVED WITH FOLLOW-UPS | BLOCKED`, kèm 1 điểm làm tốt cụ thể nếu có; bỏ qua nitpick mà formatter/linter đã lo.)*

### 8.3. Checklist Re-Review (khi dev báo đã sửa)
- [ ] Review trên **delta từ commit SHA cũ** đến SHA mới, nhưng **tái đánh giá Risk Tier** cho phần code mới (fix commit vẫn có thể phát sinh logic/rủi ro mới).
- [ ] Nếu PR có ảnh hưởng UI -> **bắt buộc verify lại Runtime UI** trên code mới (không kế thừa trạng thái verified từ vòng trước).
- [ ] Gắn trạng thái rõ ràng cho từng finding vòng trước: `resolved` | `regressed` | `waived (lý do, người duyệt)` | `deferred (ticket/link, owner)`.
- [ ] Mang theo toàn bộ các mục `Not run` của vòng trước; chỉ **`APPROVED`** khi:
  - Không còn `Must Fix` đang mở.
  - Mọi `Should Fix` đã được sửa, `waived` hoặc `deferred` rõ ràng (có item `deferred` -> dùng verdict `APPROVED WITH FOLLOW-UPS`).
  - Mọi gate `Not run` vòng trước đã được chạy hoặc có waiver tường minh.
- [ ] Tổng hợp **`Pre-release / Deployment Notes`** trước khi giao QA/Go-Live: placeholder media/data cần thay, biến env/CMS/Admin cần cấu hình, thứ tự migration/deploy, feature flag và bước kiểm tra sau merge.
