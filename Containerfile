# kabli (Zig port) runtime OCI image.
#
# Published multi-arch at ghcr.io/hillar/kabli:<tag> (linux/amd64 +
# linux/arm64); the `linux-<arch>-musl` release assets are this same static
# binary.
#
# The binary is cross-compiled on the HOST (no Zig toolchain in the image):
#   zig build -Dtarget=aarch64-linux-musl -Doptimize=safe -Dstrip
# and copied in as linux/kabli (static musl, no libc needed in the image).
# Build with any OCI builder (Apple `container`, podman, buildah) on a host of
# the same architecture as the image; a cross-arch build needs QEMU/binfmt
# because the RUN step below executes inside the target arch — the static ELF
# does not change that. CI builds each arch on a native runner for this reason.
#   cp zig-out/bin/kabli linux/kabli
#   podman build -f Containerfile -t kabli:local .
#   (ENTRYPOINT is set: pass bare args, no leading 'kabli')
#   podman run --rm kabli:local --version
#
# Alpine provides the CA certificates std.http.Client scans for TLS
# (base_url=https endpoints). Rebuild the linux binary from scratch after any
# source change; the copy is manual locally by design (a stale ELF in linux/
# must never ship silently). CI stages it fresh on every run, and linux/kabli
# is gitignored so a stale or unexpected ELF can never be committed.
#
# Runs as a non-root user with a real, writable home: kabli writes its config
# and session logs under $HOME/.kabli (~/.kabli/sessions by default), so $HOME
# must be writable and non-root. Mount workspaces/temp dirs writable by this
# UID (65532); with rootless podman use `-v ./work:/work:U` or `--userns=keep-id`.

FROM alpine:3.25
RUN apk add --no-cache ca-certificates \
 && adduser -D -u 65532 -h /home/kabli kabli
ENV HOME=/home/kabli KABLI_HOME=/home/kabli
COPY linux/kabli /usr/local/bin/kabli
USER 65532:65532
ENTRYPOINT ["kabli"]
