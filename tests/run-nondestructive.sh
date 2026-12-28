#!/bin/bash
set -eu
export PATH="/usr/bin:/bin:$PATH"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
tmpdir=$(mktemp -d "$ROOT/tests/.nondestructive.XXXXXX")
trap 'rm -rf "$tmpdir"' EXIT
cp "$ROOT/linux/U-52.sh" "$ROOT/linux/U-57.sh" "$tmpdir"

failures=0
assert_detect() {
    local result="$tmpdir/KISA_RESULT/$1.json"
    # Never accept a previous run's result when the next check fails to write JSON.
    rm -f -- "$result"
    PASSWD_FILE="$3" bash "$tmpdir/$1.sh" >/dev/null
    if ! grep -Fq "\"phase\": \"detect\", \"status\": \"$2\"" "$result"; then
        printf '%s (%s): expected detect status %s\n' "$1" "$4" "$2" >&2
        cat "$result" >&2
        failures=$((failures + 1))
    fi
}

assert_detect U-52 PASS "$ROOT/tests/fixtures/passwd-clean" 'clean fixture'
assert_detect U-52 FAIL "$ROOT/tests/fixtures/passwd-duplicate" 'duplicate fixture'
grep -Fq '"phase": "remediate", "status": "MANUAL_REQUIRED"' "$tmpdir/KISA_RESULT/U-52.json"

mkdir "$tmpdir/bad"
chmod 757 "$tmpdir/bad"
printf 'clean:x:1000:1000::%s/missing:/bin/sh\n' "$tmpdir" > "$tmpdir/passwd-clean"
printf 'bad:x:1000:1000::%s/bad:/bin/sh' "$tmpdir" > "$tmpdir/passwd-bad"
: > "$tmpdir/passwd-empty"

assert_detect U-57 PASS "$tmpdir/passwd-empty" 'empty input'
assert_detect U-57 PASS "$tmpdir/passwd-clean" 'no eligible home directories'
assert_detect U-57 FAIL "$tmpdir/passwd-bad" 'vulnerable home fixture without a final newline'
grep -q '"fixed": false' "$tmpdir/KISA_RESULT/U-57.json"

for control in U-52 U-57; do
    assert_detect "$control" ERROR "$tmpdir/missing" 'missing input'
    assert_detect "$control" ERROR "$tmpdir" 'directory input'
done
grep -Fq '"vulnerable_count": 0, "error_count": 1' "$tmpdir/KISA_RESULT/U-57.json"

mkdir "$tmpdir/fail-cut" "$tmpdir/fail-awk" "$tmpdir/fail-cat" "$tmpdir/fail-stat"
cat > "$tmpdir/fail-cut/cut" <<'EOF'
#!/bin/bash
exit 1
EOF
cat > "$tmpdir/fail-awk/awk" <<'EOF'
#!/bin/bash
if [ "$1" = '-F:' ]; then
    exit 1
fi
exec /usr/bin/awk "$@"
EOF
cat > "$tmpdir/fail-cat/cat" <<'EOF'
#!/bin/bash
if [ "$#" -gt 0 ]; then
    /usr/bin/cat "$@"
    exit 1
fi
exec /usr/bin/cat
EOF
cat > "$tmpdir/fail-stat/stat" <<'EOF'
#!/bin/bash
if [[ "${!#}" == */unreadable ]]; then
    exit 1
fi
exec /usr/bin/stat "$@"
EOF
chmod +x "$tmpdir/fail-cut/cut" "$tmpdir/fail-awk/awk" "$tmpdir/fail-cat/cat" "$tmpdir/fail-stat/stat"

PATH="$tmpdir/fail-cut:$PATH" assert_detect U-52 ERROR "$ROOT/tests/fixtures/passwd-clean" 'UID pipeline failed'
PATH="$tmpdir/fail-awk:$PATH" assert_detect U-52 ERROR "$ROOT/tests/fixtures/passwd-duplicate" 'account lookup pipeline failed'
grep -Fq '"phase": "remediate", "status": "NOT_APPLICABLE"' "$tmpdir/KISA_RESULT/U-52.json"
PATH="$tmpdir/fail-cat:$PATH" assert_detect U-57 ERROR "$tmpdir/passwd-bad" 'read failed after partial output'
grep -Fq '"vulnerable_count": 0, "error_count": 1' "$tmpdir/KISA_RESULT/U-57.json"

mkdir "$tmpdir/unreadable"
printf 'other:x:1001:1001::%s/unreadable:/bin/sh\n' "$tmpdir" > "$tmpdir/passwd-mixed"
cat "$tmpdir/passwd-bad" >> "$tmpdir/passwd-mixed"
PATH="$tmpdir/fail-stat:$PATH" assert_detect U-57 ERROR "$tmpdir/passwd-mixed" 'home inspection failed with a known finding'
grep -Fq '"vulnerable_count": 1, "error_count": 1' "$tmpdir/KISA_RESULT/U-57.json"
grep -Fq '"phase": "remediate", "status": "MANUAL_REQUIRED"' "$tmpdir/KISA_RESULT/U-57.json"

[ "$failures" -eq 0 ]
echo 'Bash fixture tests passed.'
