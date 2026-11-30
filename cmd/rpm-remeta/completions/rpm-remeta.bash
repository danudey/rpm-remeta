# bash completion for rpm-remeta
# Load with:  source <(rpm-remeta completion bash)

# Remove one level of shell quoting from a word typed on the command line.
__rpm_remeta_dequote() {
  local w=$1
  if declare -F _comp_dequote >/dev/null 2>&1; then
    _comp_dequote "$w" && { printf '%s' "$REPLY"; return; }
  fi
  case $w in
    \'*\') w=${w:1:${#w}-2} ;;
    \"*\") w=${w:1:${#w}-2} ;;
    \'* | \"*) w=${w:1} ;;
    *) w=${w//\\/} ;;
  esac
  [[ $w == "~" || $w == "~/"* ]] && w=$HOME${w:1}
  printf '%s' "$w"
}

__rpm_remeta_complete() {
  local cur=${COMP_WORDS[COMP_CWORD]}
  local -a args=()
  local i
  for ((i = 1; i < COMP_CWORD; i++)); do
    args+=("$(__rpm_remeta_dequote "${COMP_WORDS[i]}")")
  done
  local prog
  prog=$(__rpm_remeta_dequote "${COMP_WORDS[0]}")
  local curdq
  curdq=$(__rpm_remeta_dequote "$cur")

  local out
  out=$(RPM_REMETA_COMPLETE_CUR="$curdq" "$prog" "${args[@]}" --generate-shell-completion 2>/dev/null)

  COMPREPLY=()
  local first=${out%%$'\n'*}
  case $first in
    '')
      compopt -o default 2>/dev/null
      return ;;
    '!rpm')
      compopt -o filenames 2>/dev/null
      mapfile -t COMPREPLY < <(compgen -d -- "$curdq"; compgen -f -X '!*.rpm' -- "$curdq")
      return ;;
    '!dirs')
      compopt -o filenames 2>/dev/null
      mapfile -t COMPREPLY < <(compgen -d -- "$curdq")
      return ;;
    '!none')
      return ;;
  esac

  # Lines are TOKEN or TOKEN:DESCRIPTION, with ':' in TOKEN escaped as '\:'.
  local line tok q
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    line=${line//\\:/$'\x01'}
    tok=${line%%:*}
    tok=${tok//$'\x01'/:}
    if [[ $tok == "$curdq"* ]]; then
      printf -v q '%q' "$tok"
      COMPREPLY+=("$q")
    fi
  done <<<"$out"
}

complete -F __rpm_remeta_complete rpm-remeta
