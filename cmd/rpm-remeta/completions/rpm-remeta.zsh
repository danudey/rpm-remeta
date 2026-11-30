#compdef rpm-remeta
# zsh completion for rpm-remeta
# Load with:  source <(rpm-remeta completion zsh)
# or save as _rpm-remeta in a directory on $fpath.

_rpm_remeta() {
  local cur=${(Q)words[CURRENT]}
  local prog=${(Q)words[1]}
  [[ $prog == "~" || $prog == "~/"* ]] && prog=$HOME${prog:1}
  local -a args lines
  args=("${(@Q)words[2,CURRENT-1]}")
  lines=("${(@f)$(RPM_REMETA_COMPLETE_CUR=$cur $prog "${args[@]}" --generate-shell-completion 2>/dev/null)}")
  lines=(${lines:#})  # drop empty lines

  if (( ! ${#lines} )); then
    _files
    return
  fi
  case ${lines[1]} in
    '!rpm')  _files -g '*.rpm(-.)'; return ;;
    '!dirs') _files -/; return ;;
    '!none') return 1 ;;
  esac
  # Lines are TOKEN or TOKEN:DESCRIPTION with ':' in TOKEN escaped, which is
  # exactly what _describe expects.
  _describe -t values 'value' lines
}

if [[ ${zsh_eval_context[-1]} == loadautofunc ]]; then
  _rpm_remeta "$@"
else
  compdef _rpm_remeta rpm-remeta
fi
