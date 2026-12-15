#!/usr/bin/env bash
# SeceoKnight: built-in rule descriptions without the open-source engine's names.
#
# Some built-in rules still say "New wazuh agent connected." or "OSSEC ...". Those texts
# reach the SIEM, the SOAR cases and emails. This rewrites only the text inside
# <description>...</description> of the built-in rule files (Wazuh / OSSEC -> SeceoKnight).
# Rule IDs, groups, decoders and matching are not touched.
#
# Runs when the manager starts (systemd ExecStartPre, installed by install-base-tuning.sh),
# so texts stay clean after a manager upgrade puts the original files back. Changes nothing
# when there is nothing to change. Never stops the manager from starting: if the rule check
# fails, the original files are put back.
#
#   seceoknight-rule-texts            rewrite and check
#   seceoknight-rule-texts --check    only count what would change

DIR=/opt/seceoknight; [ -d "$DIR/ruleset/rules" ] || DIR=/var/ossec
RULES="$DIR/ruleset/rules"
[ -d "$RULES" ] || { echo "seceoknight-rule-texts: no rules folder"; exit 0; }
PAT='<description>[^<]*\b([Ww][Aa][Zz][Uu][Hh]|[Oo][Ss][Ss][Ee][Cc])\b'

files=$(grep -lE "$PAT" "$RULES"/*.xml 2>/dev/null || true)
if [ -z "$files" ]; then
  [ "${1:-}" = "--check" ] && echo "Rule texts: nothing to change"
  exit 0
fi
if [ "${1:-}" = "--check" ]; then
  echo "Rule texts to rewrite: $(grep -hcE "$PAT" $files | paste -sd+ | bc 2>/dev/null || echo some) in $(echo "$files" | wc -l) file(s)"
  exit 0
fi

BK=$(mktemp -d /tmp/sk-rule-texts.XXXXXX)
for f in $files; do
  cp -p "$f" "$BK/$(basename "$f")"
  tmp=$(mktemp)
  perl -pe 's{(<description>)(.*?)(</description>)}{my($a,$b,$c)=($1,$2,$3); $b=~s/\b(wazuh|ossec)\b/SeceoKnight/gi; "$a$b$c"}ge' "$f" > "$tmp"
  cat "$tmp" > "$f"     # keep the file's owner and mode
  rm -f "$tmp"
done

ANALYSISD=$(ls "$DIR"/bin/*-analysisd 2>/dev/null | head -1)
if [ -n "$ANALYSISD" ] && ! "$ANALYSISD" -t >/tmp/sk-rule-texts.log 2>&1; then
  for f in $files; do cat "$BK/$(basename "$f")" > "$f"; done
  echo "seceoknight-rule-texts: rule check failed, original texts put back (see /tmp/sk-rule-texts.log)"
  rm -rf "$BK"; exit 0
fi
rm -rf "$BK"
echo "seceoknight-rule-texts: rewrote rule descriptions in $(echo "$files" | wc -l) file(s)"
exit 0
