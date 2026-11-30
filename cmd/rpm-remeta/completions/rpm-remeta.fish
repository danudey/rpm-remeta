# fish completion for rpm-remeta
# Load with:  rpm-remeta completion fish | source
# or save as ~/.config/fish/completions/rpm-remeta.fish

function __rpm_remeta_complete
    # Tokens before the cursor (unescaped) and the current token.
    set -l tokens (commandline -opc)
    set -l cur (commandline -ct)
    set -l out (env RPM_REMETA_COMPLETE_CUR=$cur $tokens --generate-shell-completion 2>/dev/null)

    if test (count $out) -eq 0
        __fish_complete_path $cur
        return
    end
    switch $out[1]
        case '!rpm'
            __fish_complete_suffix .rpm
            return
        case '!dirs'
            __fish_complete_directories $cur
            return
        case '!none'
            return
    end

    # Lines are TOKEN or TOKEN:DESCRIPTION, with ':' in TOKEN escaped as '\:'.
    for line in $out
        test -z "$line"; and continue
        set -l parts (string split -m 1 ':' -- (string replace -a '\\:' \x1e -- $line))
        set -l tok (string replace -a \x1e ':' -- $parts[1])
        if set -q parts[2]
            printf '%s\t%s\n' $tok (string replace -a \x1e ':' -- $parts[2])
        else
            printf '%s\n' $tok
        end
    end
end

complete -c rpm-remeta -e
complete -c rpm-remeta -f -a '(__rpm_remeta_complete)'
