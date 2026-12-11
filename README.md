# fdrop

A minimal tool for getting one file onto a computer you don't control.

You upload a file, and get back a short address. You type that address by hand
into a browser on the other machine — a shared workstation, a print station, a
friend's PC — and the file downloads. Then the link expires.

```
https://f.example.com/a3k9m
        ^^^^^^^^^^^^^^^^^^^  19 characters to type
```

The whole design falls out of that one line. The URL has to be short,
unambiguous, and free of characters that are awkward to type.

<p align="center">
  <img src="screenshot-app.png" width="420"
       alt="The fdrop page: an upload card, the freshly minted link shown in large type, and the list of active links.">
</p>

---

## Running

### Locally

```bash
make run     # http://localhost:8080
make test    # full test suite
make check   # gofmt + vet + test
```

### With Docker

A prebuilt image is published for `linux/amd64` and `linux/arm64`:

```bash
docker run -d --name fdrop -p 8080:8080 \
  -v "$PWD/data:/data" \
  -e FDROP_BASE_URL=https://f.example.com \
  ghcr.io/polimo-dev/fdrop:latest
```

Or build it yourself:

```bash
# edit FDROP_BASE_URL in docker-compose.yml, then
docker compose up -d --build
```

`FDROP_BASE_URL` is the only value you have to set. Every other variable is
listed, commented out and at its default, in `docker-compose.yml`.

The data directory is created on first start. The container runs as uid 0 so a
bind mount works with no preparation — with a non-root container user, the host
directory's ownership passes through and the service cannot create anything
under a directory owned by whoever ran `docker compose up`. The image holds one
static binary and nothing else, so there is little to reach for even so. To run
unprivileged anyway:

```bash
sudo chown -R 65532:65532 data
docker compose run --user 65532:65532 fdrop
```

Then open the site and create your account — see [First run](#first-run).

To add fdrop to a compose stack you already have:

```yaml
  fdrop:
    image: ghcr.io/polimo-dev/fdrop:latest
    ports:
      - "8080:8080"
    environment:
      FDROP_BASE_URL: https://f.example.com
    volumes:
      - ./fdrop-data:/data
    restart: unless-stopped
```

Point any uptime monitor at `/healthz`.

### TLS

fdrop speaks plain HTTP and does not terminate TLS. For anything reachable from
the internet, put it behind something that does — any reverse proxy, or a
tunnel. Session cookies are marked `Secure` automatically on requests that
arrive over TLS. If your proxy terminates TLS without setting
`X-Forwarded-Proto`, set `FDROP_COOKIE_SECURE=true`.

If a proxy is in front, also set `FDROP_TRUST_PROXY=true` so rate limiting sees
real client addresses. It defaults to **false**: with nothing in front, a
forged `X-Forwarded-For` would otherwise buy a fresh identity per request.

Behind a proxy this is not optional. Without it every request appears to come
from the proxy, so all visitors share one rate-limit allowance: five wrong
passwords from anyone lock the sign-in form for everyone, including you. Make
sure the proxy is then the only way in — publish the port on loopback, or bind
it there — because anything that can reach fdrop directly can put whatever it
likes in `X-Forwarded-For`.

---

## Configuration

Environment variables only; there is no config file. Missing or invalid values
stop startup, and every problem is reported at once rather than one per restart.

| Variable | Default | Description |
|---|---|---|
| `FDROP_BASE_URL` | **(required)** | Base of generated links, e.g. `https://f.example.com` |
| `FDROP_AUTH` | `true` | Require a login for management. `false` leaves it open |
| `FDROP_SESSION_TTL` | `720h` | How long a signed-in browser stays signed in |
| `FDROP_COOKIE_SECURE` | `auto` | `auto`, `true`, or `false` for the cookie Secure flag |
| `FDROP_PORT` | `8080` | Listen port |
| `FDROP_BIND` | `127.0.0.1` | Bind address (the image sets `0.0.0.0`) |
| `FDROP_DATA_DIR` | `./data` | Database and file storage (the image sets `/data`) |
| `FDROP_ID_LENGTH` | `5` | ID length (minimum 5) |
| `FDROP_MAX_FILE_MB` | `512` | Per-file size limit |
| `FDROP_MAX_TOTAL_GB` | `5` | Total storage cap |
| `FDROP_DEFAULT_DOWNLOADS` | `1` | Default download count |
| `FDROP_DEFAULT_EXPIRY` | `1h` | Default expiry |
| `FDROP_MAX_UPLOADS` | `2` | Concurrent uploads |
| `FDROP_TIMING_FLOOR` | `100ms` | Minimum `/{id}` response time |
| `FDROP_SWEEP_INTERVAL` | `5m` | Expiry sweep interval |
| `FDROP_TRUST_PROXY` | `false` | Read the client IP from `X-Forwarded-For` |
| `FDROP_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |

`FDROP_BASE_URL` matters most: it is the address someone will retype, and the
request's `Host` header is never used to build a link.

Credentials are **not** environment variables. They are chosen in the browser on
first run and stored hashed, so no deployment has a password sitting in a
compose file.

---

## Layout

```
main.go                      startup, signals, 30s graceful shutdown
internal/
  config/    environment loading and validation (all errors reported together)
  id/        alphabet, rejection sampling, reserved-word blacklist
  auth/      password hashing and session-token primitives
  store/     SQLite via modernc.org/sqlite (no CGO)
  blob/      disk storage: random keys, temp file then rename
  quota/     storage accounting (committed bytes + bytes in flight)
  ratelimit/ in-process token bucket, no external dependency
  server/    routing, auth, downloads, upload API, static frontend
  sweeper/   expiry collection, orphan cleanup
```

Two dependencies: `modernc.org/sqlite` and `golang.org/x/crypto` (bcrypt).
`mattn/go-sqlite3` is avoided because it requires CGO, which complicates static
builds and cross-compilation. HTTP is the standard library's `net/http` with Go
1.22+ routing patterns, and the frontend is static HTML, CSS and JS with no
build step and no framework.

The runtime image is `scratch` — the static binary and nothing else. No shell,
no package manager, no libc. (An alpine base would be larger, not smaller: it
carries busybox, apk and musl.)

Requires Go 1.27 or later.

---

## Why the IDs look like this

```go
const Alphabet = "abcdefghijklmnopqrstuvwxyz23456789" // 34 characters
```

What is missing, and why:

| Excluded | Reason |
|---|---|
| `0` | indistinguishable from lowercase `o` |
| `1` | indistinguishable from lowercase `l` |
| `A`–`Z` | `I`/`l` and `O`/`0` confusion, plus reaching for shift while typing |

No two of the remaining 34 characters look alike in a common sans-serif font.
Default length is 5, giving 34^5 ≈ 45.4 million combinations.

IDs come from `crypto/rand` with rejection sampling. Folding raw bytes with a
modulo (256 % 34 = 18) would make the first 18 characters roughly 14% more
likely; generating base64 and stripping characters skews it the same way.
Neither is used.

Real routes like `login`, `healthz` and `static` are kept on an explicit
blacklist. IDs live directly under `/`, and `admin` is exactly 5 characters, so
length alone does not separate them.

---

## How links die

Two conditions, whichever comes first:

| Condition | Default | Range |
|---|---|---|
| Download count | 1 | 1–100 |
| Elapsed time | 1 hour | 5 min – 30 days |

Expiry deletes **both** the database row and the bytes on disk. Spent downloads
are collected immediately; time expiry is handled by a sweeper every 5 minutes,
which also runs once at startup so anything that expired while the service was
down still gets cleaned up.

An expired ID and one that never existed return the **same 404**. Telling them
apart would hand an enumeration attempt a signal.

### Not spending downloads by accident

`GET /{id}` returns the file directly, with no confirmation page — the point is
that someone is typing this URL by hand on a machine they don't own, and an
extra click there is pure friction.

That means the download budget has to be protected here. These do **not** spend
a download:

- `HEAD` requests, which get the headers and nothing else
- requests marked `Sec-Purpose: prefetch`, `Purpose: prefetch`,
  `X-Purpose: preview` or `X-Moz: prefetch`, which are declined with a 503 and
  never receive the file
- transfers that break partway — the download only becomes permanent after the
  last byte is out

Without this, a browser or app that fetches a link speculatively would consume
the single allowed download before any human asked for it.

A download is claimed when a transfer starts, not when it ends, so requests that
arrive together cannot all slip in under the limit: a one-download link goes to
exactly one of them and the rest get the usual 404. If that transfer breaks, the
claim is handed back and the link works again. A client that stops reading is
cut off after two minutes without progress, so it cannot sit on a link
indefinitely.

---

## Access

Everything is served from one hostname. Download links are public; everything
else is behind a login.

| Route | Purpose | Access |
|---|---|---|
| `GET /{id}` | direct file download | public |
| `GET /healthz` | health check | public |
| `GET /robots.txt` | keep crawlers off links | public |
| `GET /` | setup, sign in, or the app | public page, gated content |
| `GET /static/{file}` | page CSS and JS | public |
| `GET /api/session` | which screen to render | public |
| `POST /api/setup` | create the account | first run only |
| `POST /api/login` | sign in | public |
| `POST /api/logout` `POST /api/password` | session actions | signed in |
| `GET /api/files` `POST /api/upload` `DELETE /api/files/{id}` | management | signed in |

### First run

Start the service and open the site root. There is no administrator yet, so the
page asks you to create one:

<p align="center">
  <img src="screenshot-setup.png" width="380"
       alt="First-run screen asking for a username and password to create the administrator account.">
</p>

From then on the root asks for those credentials instead. Setup runs exactly
once — a second attempt gets a 409, so a running instance cannot be reclaimed.

**Set up immediately after deploying.** Until you do, the account is unclaimed
and whoever reaches the URL first can take it. New certificates show up in
Certificate Transparency logs within minutes, so "nobody knows the address yet"
is not much of a shield.

Passwords are stored as bcrypt hashes (cost 12) over a SHA-256 pre-hash, so a
long passphrase is not silently truncated at bcrypt's 72-byte limit. Sessions
are random 256-bit tokens; only their digest is stored, so a leaked database
backup does not hand anyone a live session.

You can change the password from the Account panel. Doing so invalidates every
other session — that is how you evict a browser you no longer control.

### Turning authentication off

```
FDROP_AUTH=false
```

Every management endpoint becomes open to anyone who can reach the port. This
exists for instances that already sit on a trusted network (a VPN, an overlay
network, a LAN), where a login is just friction. Cross-origin writes are still
refused via `Sec-Fetch-Site`, so a browser on another site cannot drive the API,
but nothing else stands in the way. The startup log says so plainly.

---

## The cost of a short ID

A 5-character ID is scannable in principle. The defenses are layered:

1. **Short default expiry (1 download / 1 hour).** The exposure window is the
   strongest defense by a wide margin.
2. **404 rate limiting.** 20 misses per minute per client, and a client that
   has run out gets a 429 for every ID, live or not, so ignoring the 429s gets
   a scanner nowhere. An IPv6 client is counted by its /64, not by address.
   Successful downloads are not counted, so a valid link is never collateral
   damage.
3. **Constant-time responses.** Every `/{id}` response waits for the same floor
   (100ms by default) before its status line is written, so latency does not
   reveal whether an ID exists.

What this does not stop is a scan spread across many unrelated addresses: each
one gets its own allowance, and 45 million is not a large number for a botnet.
If your links carry anything that matters for longer than a few minutes, set
`FDROP_ID_LENGTH` to 7 or 8. Two more characters make the space about a
thousand times larger, and are still easy to type.

Beyond that:

- Uploads are always served as `attachment` with `Content-Type:
  application/octet-stream`. Rendering an uploaded HTML or SVG file inline would
  make this a stored-XSS host on the same origin as the admin page.
- On-disk filenames are 16 random bytes of hex; the original name lives only in
  the database. Path traversal is not defended against so much as made
  impossible to express.
- The frontend is static, so there is no server-side template for user data to
  land in. The list renders through `textContent`, and the CSP is
  `default-src 'none'`.
- Sign-in attempts are limited to 5 per minute per client, on top of bcrypt's
  cost. Only failures count, so signing in correctly never locks you out. At
  most two password checks run at a time, so the sign-in form cannot be used to
  tie up the CPU.
- Writes require a double-submit CSRF token and are refused outright when the
  browser reports the request came from another site.

---

## Memory

Designed to sit alongside other services on a 1GB VM. Measured in a container,
transferring a 300MB file:

| State | RSS |
|---|---|
| Idle | 12MB |
| 300MB upload in flight | 12MB |
| 300MB download in flight | 12MB |

Uploads stream through `multipart.Reader` into a temporary file and are renamed
into place on completion. `ParseMultipartForm` is avoided because it buffers the
entire body before the handler even runs. Downloads stream with `io.Copy`.
Resident memory is one 32KB buffer regardless of file size.

Storage limits cannot be enforced from `SUM(size)` alone, because a concurrent
upload has no row yet. Bytes still streaming in are counted separately, so two
uploads cannot both slip past the cap.

---

## License

MIT. See [LICENSE](LICENSE).
