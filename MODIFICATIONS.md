# Modifications

This is a modified version of [Teleport](https://github.com/gravitational/teleport),
based on upstream version 18.11.14 (branch `branch/v18`,
commit `e49e424d00b2`; upstream has not tagged this version). It is unofficial and not
affiliated with or endorsed by Gravitational, Inc. "Teleport" is their trademark.

Licensed under the GNU Affero General Public License v3.0, as upstream (see
[LICENSE](LICENSE)). `api/` is under Apache-2.0 (see [api/LICENSE](api/LICENSE)).

## Changes (November - December 2026)

- OIDC sign-in, including Google Workspace groups, for AGPL builds:
  `lib/auth/oidc_oss.go`, `lib/auth/oidc_google_oss.go`,
  `lib/auth/oidc_oss_api.go`, `lib/web/oidc_oss.go`, and small hooks in
  `lib/auth/apiserver.go`, `lib/web/apiserver.go`, `lib/service/service.go`
  and `lib/modules/modules.go`. Parts are ported from Teleport's own
  Apache-2.0 code as it was before upstream commit `7b4c99b491`.
- Tests and a fake identity provider: `lib/auth/oidc_oss_test.go`,
  `lib/auth/internal/fakegoogle/`.
- Links to this source code on the web sign-in page and in the navigation footer.
- Upstream's `.github` directory (workflow, bots, templates) removed.

The complete difference from upstream is the diff between the most recent
"Upstream source" commit and the commits after it.

## Building (linux/amd64)

Uses upstream's public buildbox images. Run from the repository root:

```sh
NODE=ghcr.io/gravitational/teleport-buildbox-node:teleport18-amd64
C7=ghcr.io/gravitational/teleport-buildbox-centos7:teleport18-amd64
docker run --rm -u 0:0 -v "$PWD:/src" -w /src $NODE \
  bash -c 'git config --global --add safe.directory "*"; make ensure-webassets'
docker run --rm -u 0:0 -e "CGO_LDFLAGS_ALLOW=-l:librdp_client\.a" \
  -v "$PWD:/src" -w /src $C7 \
  /usr/bin/scl enable devtoolset-12 'rm -rf target; git config --global --add safe.directory "*"; make full -e OS=linux ARCH=amd64 FIDO2=static REPRODUCIBLE=no TELEPORT_UPDATE_DEV_BUILD=1'
```

Binaries are written to `build/`.
