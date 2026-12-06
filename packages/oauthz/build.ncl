# The oauthz server and hosted UI, built from a snapshot of this repository
# (source.tar.gz, written by scripts/minimal-build.sh) with toolchains from the
# upstream Minimal registry pinned in minimal.toml.
let { standaloneTest, subsetOf, upstream, Attrs, BuildSpec, Local, Needs, OutputBin, OutputData, Source, .. } = import "minimal.ncl" in
{
  name = "oauthz",

  build_deps = [
    { file = "build.sh" } | Local,
    { file = "source.tar.gz", extract = true, strip_prefix = "src" } | Source,
    upstream "base",
    upstream "toolchain",
    upstream "rust",
    upstream "pkgconf",
    upstream "cmake",
    upstream "perl",
    upstream "make",
    upstream "node-lts",
    upstream "ca-certificates",
  ],

  runtime_deps = [
    upstream "glibc",
    subsetOf (upstream "gcc") ["libgcc"],
  ],

  # cargo and npm download the locked dependencies (Cargo.lock,
  # ui/package-lock.json, both checksummed).
  needs = { dns = {}, internet = {} } | Needs,

  cmd = "./build.sh",

  outputs = {
    oauthz = { glob = "usr/bin/oauthz" } | OutputBin,
    ui = { glob = "usr/share/oauthz/ui/**" } | OutputData,
  },

  attrs = { license_spdx = "Elastic-2.0" } | Attrs,

  tests = {
    smoketest = standaloneTest "/usr/bin/oauthz --version",
  },
} | BuildSpec
