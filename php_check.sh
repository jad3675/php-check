#!/usr/bin/env bash
# Exposure check for CVE-2026-128988 (GHSA-8w5p-3fr7-83xp)
# PHP shell-escaping bypass with legacy multibyte charsets.
# Read-only: runs nothing but php -r snippets, config reads and grep.
#
# Usage: ./php-cve-2026-128988-check.sh [app_code_dir ...]

set -u
RED=$'\e[31m'; YEL=$'\e[33m'; GRN=$'\e[32m'; RST=$'\e[0m'
bad()  { echo "  ${RED}[VULN]${RST} $*"; }
warn() { echo "  ${YEL}[CHECK]${RST} $*"; }
ok()   { echo "  ${GRN}[OK]${RST} $*"; }

LEGACY_RE='gbk|gb18030|gb2312|big5|euc-?tw|sjis|shift_?jis|cp93[26]|cp949|cp950'

echo "== 1. PHP binaries and versions =="
mapfile -t BINS < <( { command -v php; ls /usr/bin/php[0-9]* /usr/local/bin/php* \
    /opt/remi/php*/root/usr/bin/php /opt/cpanel/ea-php*/root/usr/bin/php 2>/dev/null; } \
    | xargs -r -n1 readlink -f 2>/dev/null | sort -u | grep -v -- '-config$\|ize$' )

[ ${#BINS[@]} -eq 0 ] && echo "  no php CLI found"
for b in "${BINS[@]}"; do
  v=$("$b" -r 'echo PHP_VERSION;' 2>/dev/null) || continue
  verdict=$("$b" -r '
    $v=PHP_VERSION; $p=["8.2"=>"8.2.37","8.3"=>"8.3.38","8.4"=>"8.4.29","8.5"=>"8.5.14","8.6"=>"8.6.1"];
    $br=PHP_MAJOR_VERSION.".".PHP_MINOR_VERSION;
    if(!isset($p[$br])) echo version_compare($v,"8.2","<")?"EOL":"UNKNOWN";
    else echo version_compare($v,$p[$br],">=")?"PATCHED":"OLD:".$p[$br];')
  case $verdict in
    PATCHED) ok "$b  $v" ;;
    EOL)     bad "$b  $v  (end of life, no upstream fix)" ;;
    OLD:*)   bad "$b  $v  (fixed in ${verdict#OLD:}; distro packages may backport, see section 5)" ;;
    *)       warn "$b  $v  (unrecognized branch)" ;;
  esac
done
for f in $(ls /usr/sbin/php-fpm* /usr/local/sbin/php-fpm* 2>/dev/null); do
  echo "  fpm: $f -> $($f -v 2>/dev/null | head -1)"
done

echo; echo "== 2. Locale (PHP side and shell side) =="
echo "  this shell: LANG=${LANG:-unset} LC_CTYPE=${LC_CTYPE:-unset} LC_ALL=${LC_ALL:-unset}"
[ -f /etc/default/locale ] && echo "  /etc/default/locale: $(tr '\n' ' ' </etc/default/locale)"
[ -f /etc/locale.conf ]    && echo "  /etc/locale.conf: $(tr '\n' ' ' </etc/locale.conf)"
echo "  /bin/sh -> $(readlink -f /bin/sh)"
if locale -a 2>/dev/null | grep -Eiq "$LEGACY_RE"; then
  warn "legacy multibyte locales installed: $(locale -a | grep -Ei "$LEGACY_RE" | tr '\n' ' ')"
else
  ok "no GBK/GB18030/Big5/Shift_JIS/EUC-TW locales installed"
fi

echo "  service environments (php-fpm, apache, systemd units):"
hits=$(grep -rEis "(LANG|LC_ALL|LC_CTYPE).*($LEGACY_RE)" \
  /etc/php* /etc/opt/remi /opt/cpanel/ea-php*/root/etc /etc/apache2 /etc/httpd \
  /etc/systemd/system /lib/systemd/system /etc/sysconfig /etc/default 2>/dev/null)
if [ -n "$hits" ]; then bad "legacy charset set in a service environment:"; echo "$hits" | sed 's/^/      /'
else ok "no legacy LANG/LC_* found in PHP, web server or systemd config"; fi
for pid in $(pgrep -f 'php-fpm: pool|apache2|httpd' 2>/dev/null | head -5); do
  e=$(tr '\0' '\n' < /proc/$pid/environ 2>/dev/null | grep -E '^(LANG|LC_ALL|LC_CTYPE)=')
  [ -n "$e" ] && echo "    pid $pid: $(echo $e)"
done

echo; echo "== 3. mail() path =="
for b in "${BINS[@]}"; do
  "$b" -r 'printf("  %s: sendmail_path=%s | mail.force_extra_parameters=%s\n",
     PHP_BINARY, ini_get("sendmail_path") ?: "(empty)",
     ini_get("mail.force_extra_parameters") ?: "(unset)");' 2>/dev/null
done
echo "  (CLI ini only; check FPM pools with: php-fpmX.Y -tt 2>&1 | grep -i mail)"

echo; echo "== 4. Behavior test (no commands executed) =="
loc=$(locale -a 2>/dev/null | grep -Ei 'gbk|gb18030' | head -1)
if [ -z "$loc" ]; then
  echo "  skipped: no GBK/GB18030 locale installed to test with (which also lowers exposure)"
else
  for b in "${BINS[@]}"; do
    r=$("$b" -r 'setlocale(LC_CTYPE, $argv[1]);
         $o = escapeshellcmd("a\xB5\x7Cb");
         echo (strpos($o, "\xB5\x7C") !== false) ? "UNESCAPED" : "ESCAPED";' "$loc" 2>/dev/null)
    case $r in
      UNESCAPED) bad "$b: escapeshellcmd() leaves the pipe byte unescaped under $loc" ;;
      ESCAPED)   ok  "$b: escapeshellcmd() escapes it under $loc" ;;
      *)         warn "$b: test did not run" ;;
    esac
  done
fi

echo; echo "== 5. Distro package changelog (backported fixes) =="
if command -v dpkg-query >/dev/null; then
  for p in $(dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 'php*-common' 2>/dev/null | awk '$1=="ii"{print $2}'); do
    f=/usr/share/doc/$p/changelog.Debian.gz
    if [ -f "$f" ] && zgrep -q 'CVE-2026-128988' "$f"; then ok "$p mentions CVE-2026-128988"
    else warn "$p: no mention of CVE-2026-128988 in changelog"; fi
  done
elif command -v rpm >/dev/null; then
  for p in $(rpm -qa 'php*-common' 'php*-cli' 2>/dev/null); do
    if rpm -q --changelog "$p" | grep -q 'CVE-2026-128988'; then ok "$p mentions CVE-2026-128988"
    else warn "$p: no mention of CVE-2026-128988 in changelog"; fi
  done
fi

if [ $# -gt 0 ]; then
  echo; echo "== 6. Application code that reaches the vulnerable functions =="
  grep -rnE --include='*.php' --include='*.inc' \
    '\bescapeshellcmd\s*\(|\bescapeshellarg\s*\(|\bsetlocale\s*\(\s*LC_(CTYPE|ALL)' "$@" 2>/dev/null \
    | head -100 | sed 's/^/  /'
  echo "  mail() calls with a 5th argument (review by hand):"
  grep -rnE --include='*.php' '\bmail\s*\(([^,]*,){4}' "$@" 2>/dev/null | head -50 | sed 's/^/  /'
fi

echo; echo "Exposed = unpatched AND a legacy multibyte charset on the PHP or shell side"
echo "AND request data reaching mail() arg 5, escapeshellcmd() or escapeshellarg()."
