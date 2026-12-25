# Third-party sources for Linux portable distributions

**Review pending.** This is not a complete source offer. These inputs apply
to python-build-standalone `20261215`. Confirm scope, long-term availability
and source form before distributing. No downloads are needed
to install or run the Skill. The following optional source downloads were
available without signing in or paying on 2026-12-25 (Asia/Shanghai).

## What each source contains

- [Berkeley DB 6.0.19](https://ftp.osuosl.org/pub/blfs/conglomeration/db/db-6.0.19.tar.gz)
  (36,541,923 bytes) supplies the database code statically included in the
  Linux `_dbm` extension. Use this exact version. Keep the original `LICENSE`
  and all notices, including the source-availability condition. See also
  `licenses/python-build-standalone/LICENSE.bdb.txt` in the portable package.
- [CPython 3.14.11](https://www.python.org/ftp/python/3.14.11/Python-3.14.11.tar.xz)
  (24,249,692 bytes) includes `Modules/_dbmmodule.c`, the standard library
  and interpreter source. This is **before** the provider's build changes.
- [Provider source and patch set](https://codeload.github.com/astral-sh/python-build-standalone/tar.gz/e71e6429170678ded6b7c5033cb9a71254df6260)
  (420,406 bytes observed; save as `pbs.tar.gz`) includes `pythonbuild/downloads.json`,
  `cpython-unix/build-bdb.sh`, `cpython-unix/build-cpython.sh`,
  `cpython-unix/extension-modules.yml` and the patch set. Use the pinned
  [commit](https://github.com/astral-sh/python-build-standalone/tree/e71e6429170678ded6b7c5033cb9a71254df6260),
  not the current branch. Provider files bearing MPL notices are governed by
  the [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/).
- [pip 26.3.1](https://files.pythonhosted.org/packages/a0/8b/08f444d34df3d628402a0ab6ba23de930808fe69f56f4a6cd25aecbf7609/pip-26.3.1.tar.gz)
  (1,934,584 bytes) includes the vendored certificate bundle and notices under
  `src/pip/_vendor/certifi/`. The same certificate data is also present inside
  the Python `ensurepip` wheel.
- [certifi 2026.10.23](https://files.pythonhosted.org/packages/fd/11/b524cbd9bbdaca58608e4cf4053fd463417549e1959fa8d3aa18319f9555/certifi-2026.10.23.tar.gz)
  (136,225 bytes) includes `certifi/cacert.pem` and `LICENSE`. The notice for
  the Mozilla-derived certificate data identifies MPL-2.0. Keep that notice;
  the MPL text is also provided in `licenses/python-build-standalone/LICENSE`.
  This source link does not identify a specific upstream NSS `certdata.txt` revision.

## Verify the downloads without executing their contents

Download the archive linked at the start of each of the five entries above.
Save them in an empty directory using the filenames below.
On Linux with GNU coreutils, run in that directory:

```sh
sha256sum --check --strict <<'SHA256'
2917c28f60903908c2ca4587ded1363b812c4e830a5326aaa77c9879d13ae18e  db-6.0.19.tar.gz
700b6544c39dab58dcde2d9358e77a3408995aa1bf9fa6eb51105432fe4e6335  Python-3.14.11.tar.xz
aac4c770bdc0cb225ef78ad2766f6b56e0a727288c90be93c483dd646bce6fd3  pbs.tar.gz
ee241985dd691cdaad474d27452e5014a546fb24b174c8b6419f8b77792c6a79  pip-26.3.1.tar.gz
a9895e6e2758b371e0545e321a3a8fd1fcfd9829ada8824a936dfb16aaaf36cd  certifi-2026.10.23.tar.gz
SHA256
```

Expect five `OK` results. Stop on any missing file or mismatch. GitHub may
regenerate compressed source archives even for a fixed commit; do not ignore
a changed hash. Obtain the reviewed copy from the distributor or request a
new review against the pinned tree. These hashes describe source inputs,
not the binary packages or a reproducibility guarantee.

## Optional backup download

The same Release also supplies `rtc-<version>-source-kit.tar.gz` and its
`.sha256` sidecar. The kit backs up the five archives above and adds the
[certifi 2026.10.23 tag archive](https://github.com/certifi/python-certifi/archive/refs/tags/2026.10.23.tar.gz)
(136,235 B, SHA-256 `2780dc8e8ee06a835e0f0285d9e234edc56dbabdfbc0ec2195b9ee93dc0f8ff8`),
which retains the Makefile and `strip-non-ascii` tooling for certificate-source
review. It is optional, not required to install the Skill, and its sidecar is
separate from `SHA256SUMS`. After verifying the kit asset's release
attestation, verify its sidecar and the documented source contents. The kit
manifest marks review as pending; backup availability is not a legal sign-off.
