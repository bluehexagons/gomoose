# gomoose
Go Minimal Web Server - Go MWS - Gomoose

## Installation

Requires Go 1.27.5 or newer.

```bash
go install github.com/bluehexagons/gomoose@latest
```

Or download from [Releases](https://github.com/bluehexagons/gomoose/releases).

The current `main` branch includes the features documented below. Install it
with this command.

```bash
go install github.com/bluehexagons/gomoose@main
```

## Usage

```bash
gomoose                    # Serve current directory on HTTP :80 and HTTPS :443
gomoose ./site             # Serve a specific directory (or use -dir)
gomoose -local             # Quick local preview on http://127.0.0.1:8080
gomoose ./site -local      # Local preview of ./site on http://127.0.0.1:8080
gomoose -local -nohttp     # Local HTTPS preview on https://127.0.0.1:8443
gomoose -port 8080         # Custom HTTP port
gomoose -sslport 0         # Disable HTTPS
gomoose -nohttp            # HTTPS only
gomoose -savekeys          # Save generated SSL certificates
gomoose -version           # Print version
```

Flags can appear before or after the directory. Use `--` before a directory name
that starts with `-`. `-sslhost` defaults to `-host` when unset. Run
`gomoose -help` for all options.

## SSL

HTTPS is enabled by default. If no certificate files exist, a self-signed certificate is generated automatically (covering `localhost`, `127.0.0.1`, `::1`, and any configured non-wildcard bind host). Place `cert.crt` and `cert.key` in the working directory or specify paths with `-cert` and `-key`.

Certificate and key paths are resolved from the working directory. The configured private key is blocked on every file open and hidden from directory listings, including directory indexes and symlink or hard-link aliases inside the content directory.

## Development

Basaltwater on Debian is the reference environment; Go 1.27.5+ and a C compiler
for race tests are sufficient without Basaltwater. From a checkout:

```bash
go build ./...
go test -race ./...
go vet ./...
```

For a local preview, select a directory containing only the intended web content
and bind an unprivileged port on loopback:

```bash
go run . -local /absolute/path/to/site
```

Open <http://127.0.0.1:8080/>. This avoids binding ports 80/443 or creating
certificates for a local HTTP preview. For an authorized remote preview on
Basaltwater, follow the shared `basaltwater-web-gateway` skill to forward this
existing loopback service through managed HTTPS. Keep host setup and TLS
configuration out of project scripts. The
[shared project standards](https://github.com/bluehexagons/basaltwater/blob/main/docs/agents/project-standards.md)
also apply to agent work; native Go development remains independent.

### GitHub Actions

The Build workflow runs on pushes to `main` and through manual dispatch by a
maintainer. The Release workflow runs on pushes of `v*` tags. Keep pull request
triggers out of both workflows.

In the repository's Actions settings, keep **Require approval for all external
contributors** enabled. This also covers workflows introduced by a fork pull
request. Leave those runs unapproved and use the local development checks above
when reviewing a contribution.
