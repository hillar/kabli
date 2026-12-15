## Downloads

`<tag>` below is this release's tag (e.g. `v0.1.0`).
Each archive contains `kabli`, `README.md` and `LICENSE`.

| platform | asset | runtime |
|---|---|---|
| Linux x86_64 | `kabli-<tag>-linux-x86_64-musl.tar.gz` | static musl, no libc dependency (runs on Alpine and glibc) |
| Linux aarch64 | `kabli-<tag>-linux-aarch64-musl.tar.gz` | static musl, no libc dependency |
| macOS arm64 | `kabli-<tag>-macos-arm64.tar.gz` | unsigned |
| macOS x86_64 | `kabli-<tag>-macos-x86_64.tar.gz` | unsigned |

Checksums: `kabli-<tag>-sha256sums.txt` — in the download directory run
`sha256sum -c kabli-<tag>-sha256sums.txt`.

## Container image

`ghcr.io/hillar/kabli:<tag>` — multi-arch OCI image (`linux/amd64`, `linux/arm64`),
built from `Containerfile` on `alpine:3.25` with the same static binary. Runs as
uid `65532` with `HOME=/home/kabli` and `ENTRYPOINT ["kabli"]`.
`:latest` is moved only for non-prerelease tags.
