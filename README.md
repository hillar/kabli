# kabli

Kabli is a headless AI agent runner. Kabli stops the model when the model
repeats itself, repeats a tool call, or makes no progress.

- Run kabli from a script or a harness: read [docs/FIRST-RUN.md](docs/FIRST-RUN.md).
- Wire and guard details: read [docs/PECULIARITIES.md](docs/PECULIARITIES.md).

## Install

Linux builds are static musl. macOS builds are unsigned.

| platform | asset | libc |
|---|---|---|
| Linux x86_64 | `kabli-<tag>-linux-x86_64-musl.tar.gz` | static musl — no deps (Alpine, glibc) |
| Linux aarch64 | `kabli-<tag>-linux-aarch64-musl.tar.gz` | static musl — no deps |
| macOS arm64 | `kabli-<tag>-macos-arm64.tar.gz` | unsigned |
| macOS x86_64 | `kabli-<tag>-macos-x86_64.tar.gz` | unsigned |

Releases: https://github.com/hillar/kabli/releases
Verify the download: `sha256sum -c kabli-<tag>-sha256sums.txt`.

Container image (multi-arch `linux/amd64`, `linux/arm64`), built from
`Containerfile`. The image runs as uid `65532`.

```sh
podman pull ghcr.io/hillar/kabli:latest
```

`:latest` is the newest stable release. For a prerelease or a fixed
release, use the exact tag: `ghcr.io/hillar/kabli:<tag>`.
Tags and versions: [github.com/hillar/kabli/pkgs/container/kabli](https://github.com/hillar/kabli/pkgs/container/kabli).

---

Kabli (tuntud ka kui kartulikonks või kook) on Eesti traditsiooniline põllutööriist, mida kasutatakse kartulite mullast väljakaapimiseks.
Tegemist on varre otsa kinnitatud pika, täisnurga all või konksjalt painutatud metallist harude või teraga, millega sai mugulaid mugavalt pesast kätte ilma neid vigastamata. Sõna "kabli" (omastavas kabli, osastavas kablit) tähistab murdekeeles laiemalt ka konksu või koogu kujulist tööriista.


----


## Purpose

Kabli stops the model when it gets stuck. Kabli does not let the model
waste time or tokens on the same mistake.

### 1. The text repeats

Kabli reads the text while the model writes it. If the text repeats, or
if the punctuation continues without end, kabli stops the stream. Kabli
tells the model to review the work and to use a different method.

The model gets one more try. If the model gets stuck again, kabli stops
the loop and tries to collect a final report.

### 2. The model repeats a tool call

Kabli records each tool call, its arguments and its result. If the model
calls the same tool with the same arguments and gets the same result,
kabli does not run the call.

A different result is progress. A different error is not a loop.

### 3. The model repeats a failed approach

An optional detector finds cycles, the same error again, and almost the
same tool-call pattern across steps. The detector warns the model or
starts the same stop and recovery.

The detector is off by default.

### Other limits

These limits also apply:

* **Step limit:** stops too many model requests.
* **Continue budget:** stops automatic retries without end.
* **No-progress limit:** makes the model write a report when tool steps
  continue without a meaningful reply.
* **Final report:** after a stop, kabli sends one last request and collects
  the report, if the run has a report schema.

## The basic idea

Kabli finds the problem, gives the model one more try, and stops the run
if the problem continues.

**The model can make a mistake. The model cannot make the same mistake
without end.**
