#!/usr/bin/env bash
# setup.sh --template unpacks a zip that came from the control plane, so the zip is untrusted:
# entries with absolute paths, `..` or symlinks are refused (nothing is written), and a file the
# user already has is kept, not overwritten. Uses a file:// control-plane URL, no network.
#
#   scripts/tests/test-setup-sh-template.sh
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SETUP_SH="$ROOT/scripts/setup.sh"
command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 is needed to build hostile zips"; exit 0; }
fail=0
check() { local d="$1"; shift; if "$@"; then echo "ok: $d"; else echo "FAIL: $d" >&2; fail=1; fi; }

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkzip() { # mkzip <out.zip> <kind>
  python3 -I - "$1" "$2" <<'PY'
import sys, zipfile
out, kind = sys.argv[1], sys.argv[2]
z = zipfile.ZipFile(out, "w")
z.writestr("hello/index.html", "template page\n")
z.writestr("hello/README", "template readme\n")
if kind == "dotdot":
    z.writestr("../escaped.txt", "evil\n")
elif kind == "nested-dotdot":
    z.writestr("hello/../../escaped.txt", "evil\n")
elif kind == "absolute":
    z.writestr("/tmp/ct-template-absolute-escape", "evil\n")
elif kind == "symlink":
    i = zipfile.ZipInfo("hello/link"); i.create_system = 3; i.external_attr = (0o120777 << 16)
    z.writestr(i, "/etc/passwd")
z.close()
PY
}

# run_template <kind> <workdir>: serve <kind>'s zip from file:// and run the template step.
run_template() {
  local kind="$1" wd="$2" mirror="$T/m-$1"
  mkdir -p "$mirror/downloads" "$wd"
  mkzip "$mirror/downloads/hello-world-pipeline.zip" "$kind"
  (cd "$wd" && env -i PATH="$PATH" HOME="$wd" bash -c "set -uo pipefail; C_B='' C_G='' C_Y='' C_R='' C_0=''; source '$SETUP_SH'; WANT_TEMPLATE=1; CT_AGENT_CP_URL='file://$mirror'; maybe_install_template; echo rc=\$?" 2>&1)
}

# --- a clean archive is installed
out=$(run_template clean "$T/w-clean")
check "clean: files unpacked" test "$(cat "$T/w-clean/template/hello/index.html" 2>/dev/null)" = "template page"
check "clean: the zip itself is not left behind" test ! -e "$T/w-clean/template/hello-world-pipeline.zip"

# --- hostile archives write nothing, anywhere
for kind in dotdot nested-dotdot absolute symlink; do
  out=$(run_template "$kind" "$T/w-$kind")
  check "$kind: refused with a warning" grep -q "refusing\|not installed" <<<"$out"
  check "$kind: nothing escaped the work directory" test ! -e "$T/escaped.txt" -a ! -e "$T/w-$kind/escaped.txt" -a ! -e /tmp/ct-template-absolute-escape
  check "$kind: nothing was installed into ./template" test -z "$(find "$T/w-$kind/template" -type f 2>/dev/null)"
done

# --- the user's own files are not overwritten silently
mkdir -p "$T/w-keep/template/hello"
printf 'my edited page\n' > "$T/w-keep/template/hello/index.html"
out=$(run_template clean "$T/w-keep")
check "keep: the user's file is untouched" test "$(cat "$T/w-keep/template/hello/index.html")" = "my edited page"
check "keep: the warning names the kept file" grep -q "kept your existing template/hello/index.html" <<<"$out"
check "keep: the missing file is still added" test "$(cat "$T/w-keep/template/hello/README" 2>/dev/null)" = "template readme"

# --- a symlinked template directory is not written through
mkdir -p "$T/w-link/elsewhere"; ln -s "$T/w-link/elsewhere" "$T/w-link/template"
out=$(run_template clean "$T/w-link")
check "symlinked ./template: nothing written through it" test -z "$(find "$T/w-link/elsewhere" -type f)"

[ "$fail" -eq 0 ] && echo "all template checks passed"
exit "$fail"
