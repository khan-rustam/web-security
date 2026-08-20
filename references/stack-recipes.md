# Stack recipes

Concrete implementations of the 20 points for the stacks on this machine:
FastAPI + SQLAlchemy · NestJS + Prisma · Express + Mongoose · Flask · Next.js
App Router · Flutter. Load this when implementing or fixing a point.

---

## 1 · 2 · 3 — Secrets

**Fail closed at startup. Never fall back to a literal.**

```python
# FastAPI — app/core/config.py
class Settings(BaseSettings):
    jwt_secret: str            # no default → pydantic refuses to start without it
    database_url: str

    @field_validator("jwt_secret")
    @classmethod
    def _strong(cls, v: str) -> str:
        if len(v) < 32 or v in {"change-me", "secret", "dev"}:
            raise ValueError("JWT_SECRET is unset or a placeholder")
        return v
```

```ts
// NestJS — config/configuration.ts
const required = (k: string): string => {
  const v = process.env[k];
  if (!v || v.startsWith('change-me')) throw new Error(`${k} is unset or a placeholder`);
  return v;
};
export const configuration = () => ({
  jwt: { accessSecret: required('JWT_ACCESS_SECRET') },
});
```

**Next.js:** anything under `NEXT_PUBLIC_*` is inlined into the client bundle and
is public forever. Secrets go in unprefixed vars, read only in server components,
route handlers, or server actions. Verify: `grep -r "SECRET" .next/static/`.

**Purging a committed secret:** rotate the credential first — history rewriting
does not un-leak it. Then `git filter-repo --path .env --invert-paths`, force-push,
and tell every clone holder to re-clone.

**Flutter:** `--dart-define` values are extractable from the APK/IPA. No API
secret ships in a mobile binary; the app calls your API, which holds the key.

---

## 4 — RLS / data-layer authorization

```sql
-- Supabase / Postgres: deny by default, then grant
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY orders_owner ON orders
  FOR ALL USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
```

```js
// Firebase — never `if true`
match /users/{uid} {
  allow read, write: if request.auth != null && request.auth.uid == uid;
}
```

**API-mediated (the default here):** there is no RLS layer, so the database must
be unreachable from the internet (bind to localhost or a private network, no
public port) and **every** query must carry the scope from point 7. Write it down
as the compensating control — an unenforced claim is worse than no claim.

---

## 6 · 7 — Server-side auth and record scoping

```python
# FastAPI — scope comes from the token, never the path
@router.get("/orders/{order_id}", response_model=OrderOut)
async def get_order(
    order_id: UUID,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    order = await db.scalar(
        select(Order).where(Order.id == order_id, Order.user_id == user.id)
    )
    if not order:
        raise HTTPException(404)   # 404, not 403 — do not confirm existence
    return order
```

```ts
// Prisma — the owner predicate goes in the where clause, not an if-statement after
const order = await prisma.order.findFirst({
  where: { id: params.id, userId: session.user.id },
});
if (!order) notFound();
```

**Next.js App Router:** `middleware.ts` is a routing convenience, not a security
boundary — CVE-2025-29927 let a crafted header skip it entirely. Re-check the
session inside every server component, route handler, and server action:

```ts
export async function GET(req: Request) {
  const session = await auth();
  if (!session) return new Response('Unauthorized', { status: 401 });
  // ...
}
```

---

## 8 · 14 · 17 — Field tampering, validation, response shape

```python
# One strict schema in, one explicit schema out. Never the ORM row.
class OrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")   # unknown fields → 422
    product_id: UUID
    quantity: int = Field(ge=1, le=100)
    # note: no price, no user_id, no status — the server decides those

class OrderOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    quantity: int
    total: Decimal
    # no internal_notes, no cost_price, no user.password_hash

@router.post("", response_model=OrderOut, status_code=201)
async def create(body: OrderCreate, user: User = Depends(get_current_user)):
    order = Order(
        product_id=body.product_id,
        quantity=body.quantity,
        user_id=user.id,                       # from session
        total=await price_for(body.product_id, body.quantity),  # server-computed
    )
```

Never `Order(**body.model_dump())` — it re-opens every field the schema was
meant to close.

```ts
// Zod — .strict() is what rejects unknown keys
const CreateOrder = z.object({
  productId: z.string().uuid(),
  quantity: z.number().int().min(1).max(100),
}).strict();

const parsed = CreateOrder.safeParse(await req.json());
if (!parsed.success) return Response.json({ error: 'invalid' }, { status: 422 });
```

```ts
// Mongoose — whitelist explicitly; never Object.assign(doc, req.body)
const { name, email } = req.body;
await User.findByIdAndUpdate(req.user.id, { name, email }, { runValidators: true });
```

---

## 9 · 10 · 11 — Sessions, passwords, rate limits

```python
response.set_cookie(
    "access_token", token,
    httponly=True,                       # JS cannot read it
    secure=settings.is_production,       # HTTPS only
    samesite="lax",                      # "strict" if no cross-site flows
    max_age=900,
    path="/",
)
```

Tokens do **not** go in `localStorage`. If a refresh token must survive a reload,
it belongs in an httpOnly cookie; the access token can stay in memory only.

```python
from argon2 import PasswordHasher
ph = PasswordHasher()                    # argon2id defaults are sound
hashed = ph.hash(password)
try:
    ph.verify(hashed, attempt)
except VerifyMismatchError:
    ...
```

```python
# slowapi — per-IP; pair with a per-account counter in Redis
@router.post("/login")
@limiter.limit("5/minute")
async def login(request: Request, body: LoginIn):
    if await failed_attempts(body.email) >= 10:
        raise HTTPException(429, "temporarily locked")
```

Behind a proxy, configure trusted proxies so the limiter keys on the real client
IP — otherwise every request shares one key and the limit is useless.

---

## 12 — Bot protection, failing closed

```python
async def verify_turnstile(token: str) -> bool:
    try:
        r = await client.post(VERIFY_URL, data={"secret": SECRET, "response": token}, timeout=5)
        return r.json().get("success", False)
    except Exception:
        return False          # verifier unreachable → reject, never pass
```

---

## 13 — Parameterised queries

```python
await db.execute(text("SELECT * FROM users WHERE email = :email"), {"email": email})   # bound
# never: text(f"SELECT * FROM users WHERE email = '{email}'")

ALLOWED_SORT = {"created_at", "name"}                 # identifiers can't be bound
col = ALLOWED_SORT.get(request.sort) or "created_at"  # allowlist, not interpolation
```

Prisma: use `$queryRaw` (tagged template, parameterised), never `$queryRawUnsafe`.

---

## 15 — Escaping user content

```tsx
import DOMPurify from 'isomorphic-dompurify';

<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(post.body) }} />
```

Static JSON-LD is fine unsanitised. Anything a user or CMS author typed is not.

---

## 16 — File uploads

```python
ALLOWED = {"image/jpeg": ".jpg", "image/png": ".png", "application/pdf": ".pdf"}
MAX = 5 * 1024 * 1024

data = await file.read(MAX + 1)
if len(data) > MAX:
    raise HTTPException(413)

kind = magic.from_buffer(data, mime=True)     # sniff content, not the header
if kind not in ALLOWED:
    raise HTTPException(415)

name = f"{uuid4()}{ALLOWED[kind]}"            # discard the client filename entirely
```

Store outside the webroot or in object storage, serve with
`Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`. SVG is
executable HTML — treat it as such or refuse it.

---

## 18 · 19 — Headers and HTTPS

```ts
// next.config.ts
async headers() {
  return [{
    source: '/:path*',
    headers: [
      { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains; preload' },
      { key: 'X-Content-Type-Options', value: 'nosniff' },
      { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
      { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
      { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'; object-src 'none'" },
    ],
  }];
}
```

```
# Caddy does 80→443 and TLS automatically; add the rest
header {
    Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
    X-Content-Type-Options "nosniff"
    Referrer-Policy "strict-origin-when-cross-origin"
}
```

CORS is not a security header: `allow_origins` must be an explicit list whenever
`allow_credentials=True`. `["*"]` with credentials is rejected by browsers and
signals the config was never thought through.

Gate API docs: `docs_url="/docs" if not settings.is_production else None`.

---

## 20 — Dependency scanning

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: npm
    directory: /frontend
    schedule: { interval: weekly }
  - package-ecosystem: pip
    directory: /backend
    schedule: { interval: weekly }
```

```yaml
# CI must fail, not warn
- run: npm audit --audit-level=high
- run: pip-audit --strict
```
