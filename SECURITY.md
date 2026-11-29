# Security

ph4ntom IDA Bridge runs code inside the IDA Pro process. Treat access to the
bridge as equivalent to local code execution under the IDA user's account.

## Secure defaults

- The server binds to `127.0.0.1`.
- Session tokens (`~/.ph4ntom_ida_bridge_token` and `~/.ph4ntom_ida_bridge_token_<port>`)
  and the multi-instance registry (`~/.ph4ntom_ida_instances.json`) are written
  atomically using POSIX mode `0600` or a protected Windows owner-only DACL
  before bytes hit disk. A new token is published only after successfully
  binding the port, and stale registry entries for exited PIDs are pruned.
- Dynamic IDAPython execution (`/api/exec`, `/api/dbg/cmd`, `/api/dbg/appcall`,
  and non-empty breakpoint/watchpoint `condition` expressions) is disabled unless
  `IDA_BRIDGE_ALLOW_EXEC=1` is present before IDA starts.
- Launching or attaching to a local process (`POST /api/dbg/start`,
  `POST /api/dbg/attach`, local `POST /api/dbg/load`, and `POST /api/dbg/run-to`
  when no debug session is active) is disabled unless `IDA_BRIDGE_ALLOW_DBG_START=1`
  or `IDA_BRIDGE_ALLOW_EXEC=1` is set before IDA starts.
- `HTTP GET` routes never write files to disk (`?output=` / `?save_path=` on
  `GET` returns HTTP `400`).
- Server-side file reads (`POST /api/import-header`, `POST /api/dbg/breakpoints/import`
  with `path`) and server-side file writes (`POST /api/decompile-batch`,
  `POST /api/dbg/breakpoints/export`, `POST /api/dbg/evidence` with `output_path`)
  are rejected unless trusted root directories are configured through
  `IDA_BRIDGE_ALLOWED_IMPORT_ROOTS` and `IDA_BRIDGE_ALLOWED_EXPORT_ROOTS`
  respectively, with symlink/reparse-point and credential-filename protections.
  CLI and MCP tools perform file export/import client-side by default.
- POST bodies are limited to 5 MiB; unhandled server errors never expose host
  file paths or Python tracebacks in HTTP responses.
- Browser CORS access is limited to localhost origins.
- Up to 16 HTTP connections and four event subscribers are accepted. Idle socket
  reads expire after five seconds; memory transfers are limited to 1 MiB.
- Set `IDA_BRIDGE_READ_ONLY=1` before starting IDA to reject all POST requests.
  The read-only allowlist covers `POST /api/decompile-batch` (without server-side
  output), `POST /api/dbg/search-memory`, `POST /api/dbg/evidence`,
  `POST /api/batch-query` (read operations only), `POST /api/cache/clear`, and
  `POST /api/session/close` with `save=false`.
- HTTP clients ignore environment proxies/netrc, reject non-loopback URLs
  (`host.docker.internal` requires explicit `IDA_BRIDGE_ALLOW_DOCKER_HOST=1`),
  validate registry `token_path` values before reading them, never retry HTTP 500
  responses, and never follow redirects. Transport failures after writes report
  uncertain delivery; inspect the database before repeating such a request.

## Managed headless sessions (7.0.0)

- `core/headless.py` starts idalib workers, TVHEADLESS `idat`, or a supervised
  GUI from argument lists without a shell. The binary path is resolved to an
  absolute regular file (so it can never be parsed as an IDA switch), and bridge
  token/registry files are refused as targets.
- Child processes inherit the caller's environment except
  `IDA_BRIDGE_DISABLE_AUTH`, `IDA_BRIDGE_TOKEN`, `IDA_BRIDGE_TOKEN_FILE`,
  `IDA_BRIDGE_URL` and session variables, which are removed or set by the
  supervisor. Authentication therefore cannot be disabled for a managed session,
  and each session writes its own per-port token file with the owner-only DACL.
  `IDA_BRIDGE_ALLOW_EXEC` and `IDA_BRIDGE_ALLOW_DBG_START` are inherited exactly
  as set by the user and never added by the supervisor.
- Workers bind `127.0.0.1` only (enforced by `BridgeHTTPServer`) on a port in
  `13370..13389`.
- `POST /api/session/close` and idle expiry apply only to processes started with
  `IDA_BRIDGE_MANAGED_SESSION=1` by the supervisor. Interactive sessions return
  HTTP 403. The supervisor terminates a process only when the caller passes
  `force=true`, never after a rejected close request with `save=true`, and only
  if the registry still maps the session's port to the same managed PID.
- Readiness is confirmed with a random per-launch nonce returned only by the
  authenticated `GET /api/session`, so a different bridge listening on the chosen
  port is never adopted. Children run with the private session directory as their
  working directory, not the directory of the analyzed sample.
- Only requests that carried the valid bearer token extend the idle TTL;
  unauthenticated `ping`/`schema` probes cannot keep a session alive.
- Session logs live in `~/.ph4ntom_ida_sessions/` and are created with the same
  owner-only DACL / `0600` mode as token files. They contain IDA output and file
  paths, never token values.
- `IDA_BRIDGE_IDALIB_PYTHON` selects the interpreter for idalib workers; it must
  point to an existing file and is executed with a fixed argument list.
- `ph4ntom-ida mcp-config --install` writes client configuration files with the
  user's existing permissions, never embeds tokens, refuses symlinks/junctions and
  invalid files, and keeps a timestamped backup.

## Bounded work

- `batch_query`: at most 64 operations, each in its own main-thread callback,
  with a response budget of 4 KiB–4 MiB (default 256 KiB).
- `search_instructions`: at most 16 pattern elements of 256 characters; glob
  matching is linear-time (at most 8 `*` per element) and regex mode rejects
  nested quantifiers. IDA's main thread only collects instruction text in 150 ms
  slices; matching runs on the HTTP thread within a 0.5–60 s budget.
- `get_struct_field_xrefs`: at most 200,000 xrefs scanned and 1,000 returned per page.
- `patch_asm`: at most 64 instructions and 4,096 overwritten items per patch.

The socket deadline is not an IDA execution deadline: a queued main-thread
operation may finish after a caller disconnects. The bridge does not promise
transactional rollback for arbitrary IDA state, debugger operations or scripts.
Read-only mode blocks HTTP mutations; it is not a sandbox for IDA or other plugins.
Protect the local account and trusted import directories as well as the token.

Do not expose port 13370 through a public interface, port-forward, reverse
proxy, or shared development tunnel. Do not disable authentication on an
untrusted machine.

## Reporting a vulnerability

Open a private GitHub security advisory for the repository. Do not publish
working exploits or session tokens in a public issue.
