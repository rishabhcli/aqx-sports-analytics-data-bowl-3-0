#!/bin/sh
set -eu

EXPECTED_UV="0.12.3"
EXPECTED_NODE="v24.19.0"
EXPECTED_PNPM="11.9.0"
EXPECTED_PACKAGE_MANAGER="pnpm@11.9.0+sha512.bd682d5d03fe525ef7c9fd6780c6884d1e756ac4c9c9fe00c538782824310dcf90e3ddc4f53835f06dfaebd5085e41855e0bcbb3b60de2ac5bbab89e5036f03b"

fail() {
  printf '%s\n' "toolchain error: $*" >&2
  exit 2
}

# GNU coreutils `stat` and BSD `stat` disagree on both the option letter and the
# format language, and each silently misinterprets the other's flags: GNU treats
# `-f` as `--file-system` and prints `?` for unknown directives instead of
# failing, so an unvalidated fallback chain returns garbage on Linux rather than
# erroring. Try each dialect, and accept only an unsigned decimal answer.
stat_field() {
  gnu_format="$1"
  bsd_format="$2"
  stat_path="$3"
  stat_value="$(stat -c "$gnu_format" "$stat_path" 2>/dev/null || true)"
  case "$stat_value" in
    '' | *[!0-9]*)
      stat_value="$(stat -f "$bsd_format" "$stat_path" 2>/dev/null || true)"
      ;;
  esac
  case "$stat_value" in
    '' | *[!0-9]*) return 1 ;;
  esac
  printf '%s\n' "$stat_value"
}

directory_owner() {
  stat_field '%u' '%u' "$1"
}

directory_mode() {
  stat_field '%a' '%Lp' "$1"
}

ensure_private_directory() {
  directory="$1"
  [ ! -L "$directory" ] || fail "private runtime path must not be a symlink: $directory"
  if [ -e "$directory" ]; then
    [ -d "$directory" ] || fail "private runtime path is not a directory: $directory"
    observed_owner="$(directory_owner "$directory")" \
      || fail "private runtime directory owner is unreadable: $directory"
    [ "$observed_owner" = "$(id -u)" ] \
      || fail "private runtime directory has a foreign owner: $directory"
  else
    mkdir -p -m 700 "$directory"
  fi
  chmod 700 "$directory"
  observed_mode="$(directory_mode "$directory")" \
    || fail "private runtime directory mode is unreadable: $directory"
  [ "$observed_mode" = "700" ] \
    || fail "private runtime directory is not mode 0700: $directory"
}

verify_platform() {
  operating_system="$(uname -s)"
  architecture="$(uname -m)"
  case "$operating_system:$architecture" in
    Darwin:arm64)
      return 0
      ;;
    Linux:x86_64)
      [ "${CI:-}" = "true" ] \
        && [ "${GITHUB_ACTIONS:-}" = "true" ] \
        && [ "${RUNNER_OS:-}" = "Linux" ] \
        && [ "${RUNNER_ARCH:-}" = "X64" ] \
        && [ "${RUNNER_ENVIRONMENT:-}" = "github-hosted" ] \
        && [ "${ImageOS:-}" = "ubuntu24" ] \
        || fail "Linux is admitted only on the declared GitHub Actions runner"
      [ -r /etc/os-release ] || fail "GitHub Actions runner lacks /etc/os-release"
      # shellcheck disable=SC1091 -- fixed operating-system identity file.
      . /etc/os-release
      [ "${ID:-}" = "ubuntu" ] && [ "${VERSION_ID:-}" = "24.04" ] \
        || fail "GitHub Actions runner must be Ubuntu 24.04 exactly"
      case "${GITHUB_RUN_ID:-}" in
        ''|*[!0-9]*) fail "GitHub Actions run identity is missing" ;;
      esac
      [ "${#GITHUB_SHA}" = "40" ] || fail "GitHub Actions source revision is missing"
      case "$GITHUB_SHA" in
        *[!0-9a-f]*) fail "GitHub Actions source revision is invalid" ;;
      esac
      [ "${GITHUB_WORKSPACE:-}" = "$(pwd -P)" ] \
        || fail "GITHUB_WORKSPACE does not identify this checkout"
      [ -n "${GITHUB_EVENT_PATH:-}" ] && [ -f "${GITHUB_EVENT_PATH}" ] \
        || fail "GitHub Actions event identity is unavailable"
      return 0
      ;;
    *)
      fail "unsupported Tier-0 platform: $operating_system/$architecture"
      ;;
  esac
}

umask 077
for private_directory in \
  .dev \
  .dev/cache \
  .dev/cache/corepack \
  .dev/cache/coverage \
  .dev/cache/hypothesis \
  .dev/cache/pycache \
  .dev/cache/pytest \
  .dev/cache/toolchain-bin \
  .dev/cache/uv \
  .dev/cache/xdg \
  .dev/logs \
  .dev/pids \
  .dev/pw-profile \
  .dev/tmp
do
  ensure_private_directory "$private_directory"
done

repository_root="$(pwd -P)"
UV_CACHE_DIR="$repository_root/.dev/cache/uv"; export UV_CACHE_DIR
XDG_CACHE_HOME="$repository_root/.dev/cache/xdg"; export XDG_CACHE_HOME
PYTHONPYCACHEPREFIX="$repository_root/.dev/cache/pycache"; export PYTHONPYCACHEPREFIX
HYPOTHESIS_STORAGE_DIRECTORY="$repository_root/.dev/cache/hypothesis"; export HYPOTHESIS_STORAGE_DIRECTORY
COVERAGE_FILE="$repository_root/.dev/cache/coverage/.coverage"; export COVERAGE_FILE
TMPDIR="$repository_root/.dev/tmp"; export TMPDIR

resolve_node() {
  if command -v node >/dev/null 2>&1 && [ "$(node --version 2>/dev/null)" = "$EXPECTED_NODE" ]; then
    command -v node
    return 0
  fi

  # Homebrew keeps versioned formulae outside the default PATH. This is only a
  # discovery fallback; Linux/CI and other platforms must put the pinned Node
  # executable on PATH.
  candidate="/opt/homebrew/opt/node@24/bin/node"
  if [ -x "$candidate" ] && [ "$("$candidate" --version 2>/dev/null)" = "$EXPECTED_NODE" ]; then
    printf '%s\n' "$candidate"
    return 0
  fi

  return 1
}

node_bin="$(resolve_node)" || fail "Node $EXPECTED_NODE is required (see .node-version)"
node_dir="$(dirname "$node_bin")"
corepack_bin="$node_dir/corepack"

toolchain_bin="$repository_root/.dev/cache/toolchain-bin"

# A nested package script that runs bare `pnpm` would otherwise resolve whatever
# pnpm happens to be on the developer's PATH, escaping the pinned Corepack
# artifact without any command in this repository naming a second version. The
# shim makes the pinned selection transitive across every child process.
write_pnpm_shim() {
  shim="$toolchain_bin/pnpm"
  shim_source="#!/bin/sh
# Generated by scripts/toolchain.sh. Do not edit; this file is rewritten on
# every toolchain invocation so the pinned pnpm cannot be shadowed.
exec $corepack_bin pnpm \"\$@\"
"
  if [ -L "$shim" ]; then
    fail "the pinned pnpm shim must not be a symlink: $shim"
  fi
  if [ ! -f "$shim" ] || [ "$(cat "$shim" 2>/dev/null)" != "$shim_source" ]; then
    printf '%s' "$shim_source" > "$shim.tmp.$$"
    chmod 700 "$shim.tmp.$$"
    mv -f "$shim.tmp.$$" "$shim"
  fi
  [ -x "$shim" ] || fail "the pinned pnpm shim is not executable: $shim"
}

prepare_node_environment() {
  verify_platform
  PATH="$node_dir:$PATH"; export PATH
  COREPACK_HOME="$repository_root/.dev/cache/corepack"; export COREPACK_HOME
  [ "$(node --version 2>/dev/null)" = "$EXPECTED_NODE" ] || fail "resolved Node is not $EXPECTED_NODE"
  [ -x "$corepack_bin" ] || fail "Node $EXPECTED_NODE must provide Corepack"
  write_pnpm_shim
  PATH="$toolchain_bin:$PATH"; export PATH
}

verify_package_manager_declaration() {
  actual_package_manager="$(node -e 'const value=require("./package.json").packageManager; if(typeof value!=="string") process.exit(3); process.stdout.write(value)')" \
    || fail "package.json must declare packageManager"
  [ "$actual_package_manager" = "$EXPECTED_PACKAGE_MANAGER" ] \
    || fail "packageManager must be the reviewed pnpm 11.9.0 artifact"
}

verify_python_runtime() {
  expected_python="$(tr -d '[:space:]' < .python-version)"
  [ "$expected_python" = "3.13.15" ] || fail ".python-version must contain 3.13.15"
  python_bin="$(uv python find "$expected_python" 2>/dev/null)" \
    || fail "uv cannot resolve an installed Python $expected_python interpreter"
  [ -x "$python_bin" ] || fail "uv resolved a missing Python interpreter: $python_bin"
  actual_python="$("$python_bin" -c 'import platform; print(platform.python_version())' 2>/dev/null)" \
    || fail "the uv-resolved Python interpreter cannot execute"
  [ "$actual_python" = "$expected_python" ] \
    || fail "Python $expected_python is required; uv resolved $actual_python"
  if [ -e .venv/bin/python ]; then
    [ -x .venv/bin/python ] || fail "repository Python exists but is not executable"
    repository_python="$(.venv/bin/python -c 'import platform; print(platform.python_version())' 2>/dev/null)" \
      || fail "repository Python cannot execute"
    [ "$repository_python" = "$expected_python" ] \
      || fail "repository Python must be $expected_python; found $repository_python"
  fi
}

run_pnpm() {
  prepare_node_environment
  verify_package_manager_declaration
  actual_pnpm="$($corepack_bin pnpm --version 2>/dev/null)"
  [ "$actual_pnpm" = "$EXPECTED_PNPM" ] || fail "Corepack did not resolve pnpm $EXPECTED_PNPM; found $actual_pnpm"
  exec "$corepack_bin" pnpm "$@"
}

run_node_tool() {
  prepare_node_environment
  [ "${1##*/}" != "pnpm" ] || fail "use the integrity-verifying pnpm mode"
  exec "$@"
}

run_python_tool() {
  verify_platform
  command -v uv >/dev/null 2>&1 || fail "uv $EXPECTED_UV is required"
  actual_uv="$(uv --version 2>/dev/null | awk '{print $2}')"
  [ "$actual_uv" = "$EXPECTED_UV" ] || fail "uv $EXPECTED_UV is required; found $actual_uv"
  verify_python_runtime
  exec "$python_bin" "$@"
}

verify() {
  verify_platform
  command -v uv >/dev/null 2>&1 || fail "uv $EXPECTED_UV is required"
  actual_uv="$(uv --version 2>/dev/null | awk '{print $2}')"
  [ "$actual_uv" = "$EXPECTED_UV" ] || fail "uv $EXPECTED_UV is required; found $actual_uv"
  verify_python_runtime

  actual_node="$("$node_bin" --version 2>/dev/null)"
  [ "$actual_node" = "$EXPECTED_NODE" ] || fail "Node $EXPECTED_NODE is required; found $actual_node"

  prepare_node_environment
  verify_package_manager_declaration
  actual_pnpm="$($corepack_bin pnpm --version 2>/dev/null)"
  [ "$actual_pnpm" = "$EXPECTED_PNPM" ] || fail "Corepack did not resolve pnpm $EXPECTED_PNPM; found $actual_pnpm"

  printf '%s\n' "[ok] toolchain: uv $actual_uv, Node $actual_node, pnpm $actual_pnpm, Python $expected_python"
}

command_name="${1:-verify}"
case "$command_name" in
  verify)
    verify
    ;;
  node)
    shift
    [ "$#" -gt 0 ] || fail "node mode requires a command"
    run_node_tool "$@"
    ;;
  pnpm)
    shift
    run_pnpm "$@"
    ;;
  python)
    shift
    run_python_tool "$@"
    ;;
  uv)
    shift
    verify_platform
    command -v uv >/dev/null 2>&1 || fail "uv $EXPECTED_UV is required"
    actual_uv="$(uv --version 2>/dev/null | awk '{print $2}')"
    [ "$actual_uv" = "$EXPECTED_UV" ] || fail "uv $EXPECTED_UV is required; found $actual_uv"
    exec uv "$@"
    ;;
  *)
    fail "unsupported mode: $command_name"
    ;;
esac
