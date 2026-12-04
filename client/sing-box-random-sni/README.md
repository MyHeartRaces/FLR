# sing-box-random-sni — audited optional client build

Offline build of the FLR-patched sing-box client. Use the source archive and
`selection.json` recorded by the current stable CI build. The archived 1.14.4
archive is also accepted for replaying the earlier recipe.

## What the patch adds

- `option/hysteria2.go`: top-level outbound field
  `flr_random_sni_suffix` (`*string`, opt-in only).
- `protocol/hysteria2/outbound.go`: when the field is set, the outbound TLS
  config is wrapped before the Hysteria client is constructed.
- `protocol/hysteria2/flr_random_sni.go`: the wrapper. For every new QUIC dial
  (including UDP port hops that open a new session) it draws 16 bytes from
  `crypto/rand`, hex-encodes them as one DNS label, and sets
  `<random>.<suffix>` as the TLS ServerName on a clone of the verified base
  config. Existing session reuse and per-stream behavior are untouched: the
  name is chosen at the dial callback, never cached across dials, and the
  immutable base config, fixed IPv4 endpoint and CA verification stay intact.
  Entropy failure or a repeated name (8 attempts) fails closed.
- `cmd/sing-box/cmd_flr_capabilities.go`: `sing-box flr-capabilities` prints
  `{"version":1,"capabilities":["hysteria2-random-sni-per-quic-dial-v1"]}`.
  The FLR runtime refuses to start a rotation-enabled profile unless the
  installed engine affirms this capability, so a stock engine never silently
  downgrades the profile.

Narrow contract enforced at construction: fixed IPv4 `server`, verified TLS
only (no insecure/utls/reality/ech/engine/disable_sni), Go TLS engine
(`STDClientConfig`) only, and a one-label seed `server_name` ending in
`.<suffix>` so a `*.<suffix>` certificate keeps verifying every rotated name.

## Non-goals

- No downloads, no package installation, no network, DNS, TLS, QUIC or tunnel
  execution. The Go commands below are native compilation/tests only.

FLR integration also requires the updated runtime in this branch: it imports
the suffix and checks the engine's capability before WAN changes. The locally
built ARM64 companion controller is a separate artifact, not a new firmware
image. Neither component is installed automatically.

## Inputs

- The verified source archive and CI selection directory for the chosen build.
- An existing stable Go toolchain that satisfies the selected release's
  `go.mod` and an existing module cache with its dependencies.

Current selections carry the FLR recipe revision. The offline build derives
its version suffix from that revision and the compiler it actually uses.
Historical selections keep their original version label for local replay.

`build.py` checks the archive SHA-256, applies the patch at its checked
anchors and verifies the recorded tree digests. It verifies the patched tree,
`go.mod`, `go.sum`, and the linked module ZIPs and extracted cache files.
Linked modules are audited separately for the host
and for each requested build target under its own GOOS/GOARCH — cross-target
builds can link platform-only modules (e.g. Linux netlink/nftables) that a
host-only audit never sees, and each of them must still match `go.sum`, the
cached ZIP and the extracted files before any compilation starts. The
receipt records host and per-target evidence plus a union view with the
target binding of every linked module.

## Build

```sh
python3 client/sing-box-random-sni/build.py \
  --archive <matching source archive> \
  --selection-dir <directory containing selection.json> \
  --workdir <fresh scratch dir> \
  --go <existing stable go executable> \
  --module-cache <existing module cache> \
  --targets linux/arm64
```

`--prepare-only` verifies the archive, manifest anchors and payload digests
without compiling. The build writes `receipt.json` with the source/patch/tree
SHA-256 chain, linked-module evidence, offline test result and artifact
hashes. Installation on a router is a separate, explicit operation.

## Tests

- Wrapper tests (`random_sni_test.go`, names `TestFLR*`): deterministic
  entropy, fake terminal QUIC dial, pure `x509.Certificate` structs — they
  cover rotation at the dial boundary, immutability of the base TLS config,
  retry, concurrent dials, entropy failure, clone sharing, wildcard/one-label
  hostname verification, and rejection of unsupported TLS modes, foreign
  engines and malformed suffixes. No TLS handshake or tunnel is executed.
- `test_builder.py`: behavioral builder checks (corrupt archive rejected
  before workspace mutation).
