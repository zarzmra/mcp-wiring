# Security model

- **An MCP configuration can run programs.** Probing a stdio server starts the
  `command` in the configuration with its `args`. An auto-discovered
  configuration (no `--config`) is never started or contacted unless
  `--connect` is passed; the output then says that connectivity was not
  verified and how to authorize the probe. An explicit `--config <path>` is
  the user's own choice and is probed unless `--no-connect` is passed.
  `--no-connect` never starts or contacts anything. Read an untrusted
  project's configuration before probing it.
- Untrusted text (server stderr, SDK/HTTP error messages, configuration
  strings) is sanitized before it reaches terminal or JSON output: complete
  ESC sequences (CSI, OSC including title changes, DCS/APC/PM/SOS, two-byte
  escapes) and every remaining C0 control except tab and newline, carriage
  return, DEL and C1 control (U+0080-U+009F, including 8-bit CSI/OSC) are
  removed. Sanitizing happens before secret redaction, so a secret split by
  control sequences is still matched.
- Remote HTTP error bodies are not included in MCP009 (only the HTTP status)
  unless `--verbose` is passed; with `--verbose` the body is sanitized and
  redacted and capped at 200 characters.
- No `shell: true`; stdio servers spawn with separated arguments.
- Only `initialize` and `tools/list` are sent (and `tools/list` only when
  the server advertises the tools capability). Tools are never executed.
  SSE-only servers are diagnosed statically and never probed.
- Per-server timeout (default 10s). On failure or timeout the whole spawned
  process tree is terminated (SIGTERM, then SIGKILL for survivors), so
  wrapper processes (npx) and grandchildren holding the stdio pipes do not
  outlive the probe; cleanup time is bounded well under a second.
- SIGINT, SIGTERM, SIGHUP and SIGQUIT stop the server being probed and its
  process tree before the CLI exits; a second signal kills them at once.
  Whatever the result of the probe, processes the server started and left
  behind are terminated too. They are found by sampling the process tree and,
  on Linux, through an environment variable given to the server
  (`MCP_WIRING_PROBE_ID`, a random id with no other meaning). Processes are
  identified by pid and start time, so a program that gets a reused pid is
  never signalled. Not found: a child whose parent dies within about 25 ms, if
  it has no marker variable (macOS, or a cleared environment); a program that
  keeps starting new processes faster than they are ended; and, on Windows,
  children that outlive a server that exited by itself. SIGKILL cannot be
  handled, and on Windows only Ctrl+C is: a server can outlive a CLI that was
  killed that way.
- stderr is capped to a 4 KiB tail; when the cap cuts a line, that line is
  dropped, because it could start in the middle of a secret. Terminal and JSON output are redacted:
  Authorization schemes (Bearer/Basic/...), JWTs, URL userinfo, sensitive
  `KEY=value` pairs (including names like `MY_CREDENTIAL`), common provider
  token prefixes, and the exact env/header/URL-credential values from the
  configuration itself, including the credential inside them (the token after
  `Bearer`, pairs such as `Password=X;`, JSON, cookies, the password of a URL),
  values referenced from `args`, `command` or `url`, credentials in options
  (`--api-key X`, `--api-key=X`, `NAME=X`, `--header=Name: X`, also inside a
  shell command) and generated-looking URL segments. Only the first 16,000
  characters of a text are kept, so that redaction cannot delay `--timeout` or
  Ctrl+C. Line breaks in server names and messages
  become spaces, so untrusted text cannot add report lines. Only missing
  variable names are reported. Known limits: values shorter than 4 characters
  are not matched, and neither are a secret written as a plain positional
  argument or one that the server transforms in other ways than URL, form,
  HTML or JSON escaping, or base64 of the whole value (for example uppercase,
  hexadecimal, a shortened copy, or base64 of a longer text). Short ordinary
  values, such as an environment variable set to `failed`, are redacted too,
  even where the word belongs to a message of this tool. Review
  output before sharing it.
- SDK diagnostics are discarded, so nothing contaminates stdout; with
  `--format json`, stdout is exactly one JSON document.
- HTTP probing only uses URLs from the configuration. Private/local
  destinations are blocked unless `--allow-local` is passed: loopback,
  RFC 1918, link-local including the cloud metadata address
  169.254.169.254, CGNAT 100.64.0.0/10, every non-public IPv6 address (next
  item), and the local
  names `localhost`, `*.localhost`, `*.local`, `*.internal`. Ordinary
  hostnames are not classified by name prefix. This is not a port scanner.
- IPv6 policy: an address is public only from `2000::` to `2cff::`, the part of
  the global unicast block `2000::/3` that IANA has not reserved, and only
  outside the special-purpose blocks (`2001::/23` except the globally reachable
  entries, `2001:db8::/32`). Everything else is blocked, including deprecated ranges such as
  `fec0::/10` (site-local) and ranges nobody has assigned. IPv4-mapped, NAT64
  (`64:ff9b::/96`) 6to4 (`2002::/16`) and ISATAP addresses are classified by the IPv4
  address they embed. ORCHIDv2 (`2001:20::/28`) stays blocked although IANA
  lists it as globally reachable: its addresses are identifiers, not
  destinations. Sources: IANA IPv6 Address Space and IPv6 Special-Purpose
  Address registries, checked on 2026-12-21.
- `--timeout` and signals also bound the DNS lookup.
- Hostnames are also resolved before connecting and blocked if any returned
  address is private. The check fails closed: an empty DNS answer, an answer
  that is not a valid IP address, or a resolution error all block the probe.
  `--allow-local` disables this private-destination protection entirely; only
  pass it for destinations you control. Known limit (TOCTOU): the HTTP fetch re-resolves the
  name, so a hostile authoritative DNS server answering with a zero TTL
  could rebind between the check and the connection. Pinning the checked IP
  is not done because it would break TLS SNI/certificate validation and
  virtual-host routing with the SDK transport. Treat the configuration file
  as trusted input; the destination check stops accidents and obvious
  metadata-endpoint probes, it is not a sandbox against a malicious config.
- A config path that sits inside the working directory but resolves outside
  it through a symlink (the file itself or a parent directory) raises
  MCP011 and is fatal with `--strict`. An explicitly passed `--config` path
  outside the working directory is allowed: that is the user's own choice.
- The config path must be a regular file; directories, FIFOs, sockets and
  devices are rejected with a diagnostic instead of being opened.
- No telemetry, no network calls besides DNS resolution for the destination
  check and the configured MCP server itself.
