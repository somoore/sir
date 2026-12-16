module github.com/somoore/sir

// Minimum language version. sir uses only pre-1.21 stdlib (no slices,
// maps, iter, slog, cmp) so this floor is conservative, not driven by
// a specific feature requirement. Do NOT raise this to match a CI
// toolchain version — that's what the `toolchain` directive below is
// for. Raising the `go` directive only gates out users who could
// otherwise build fine.
go 1.22

// Build-time toolchain. CI, release.yml, and `go build` on a developer
// machine will auto-download and use Go 1.26.12 when this directive is
// present (GOTOOLCHAIN=auto is the default since Go 1.21). Go 1.25 left
// support when 1.27 shipped, so it no longer receives security fixes;
// 1.26.12 ships the net/http fixes GO-2026-7049, GO-2026-7051 and
// GO-2026-7052 on top of GO-2026-6859 (net/http MaxBytesReader header
// race) from 1.26.11, GO-2026-6809 (crypto/x509) from 1.26.10 and the
// net/http, net/textproto, mime/multipart and crypto/tls set fixed in
// 1.26.9 (GO-2026-6603..6617).
// Do not downgrade without replacing the pin with an equally-patched version.
toolchain go1.26.12
