//! 基于 `Cli::command()` 动态反射生成 4 种 Shell 自动补全脚本（Bash / Zsh / Fish / PowerShell）

use super::args::{Cli, CompletionShell};
use clap::CommandFactory;
use std::io::{self, Write};

/// 生成并向标准输出打印指定 Shell 的自动补全脚本（零额外外部依赖）
pub fn cmd_completions(shell: CompletionShell) -> Result<(), Box<dyn std::error::Error>> {
    let script = render_completions_script(shell);
    let mut out = io::stdout().lock();
    out.write_all(script.as_bytes())?;
    out.flush()?;
    Ok(())
}

struct CompletionSubSpec {
    name: String,
    aliases: Vec<String>,
    about: String,
    opts: Vec<(String, bool)>,
}

fn append_cmd_opts(cmd: &clap::Command, opts: &mut Vec<(String, bool)>) {
    for arg in cmd.get_arguments() {
        let takes_val = arg
            .get_num_args()
            .map(|r| r.max_values() > 0)
            .unwrap_or_else(|| arg.get_action().takes_values());
        if let Some(short) = arg.get_short() {
            let s = format!("-{}", short);
            if !opts.iter().any(|(k, _)| k == &s) {
                opts.push((s, takes_val));
            }
        }
        if let Some(long) = arg.get_long() {
            let l = format!("--{}", long);
            if !opts.iter().any(|(k, _)| k == &l) {
                opts.push((l, takes_val));
            }
        }
    }
}

fn collect_completion_specs() -> (Vec<(String, bool)>, Vec<CompletionSubSpec>) {
    let cmd = Cli::command();
    let mut global_opts: Vec<(String, bool)> = vec![
        ("-h".to_string(), false),
        ("--help".to_string(), false),
        ("-V".to_string(), false),
        ("--version".to_string(), false),
    ];
    append_cmd_opts(&cmd, &mut global_opts);

    let mut subs = Vec::new();
    for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
        let mut opts: Vec<(String, bool)> =
            vec![("-h".to_string(), false), ("--help".to_string(), false)];
        append_cmd_opts(sub, &mut opts);
        for (g, g_takes) in &global_opts {
            if !opts.iter().any(|(k, _)| k == g) {
                opts.push((g.clone(), *g_takes));
            }
        }
        let about = sub
            .get_about()
            .map(|s| s.to_string())
            .unwrap_or_default()
            .replace(['\'', '"', '\n'], " ");
        let aliases = sub.get_visible_aliases().map(str::to_string).collect();
        subs.push(CompletionSubSpec { name: sub.get_name().to_string(), aliases, about, opts });
    }
    subs.push(CompletionSubSpec {
        name: "help".into(),
        aliases: Vec::new(),
        about: "Print help for a subcommand".into(),
        opts: vec![("-h".into(), false), ("--help".into(), false)],
    });
    (global_opts, subs)
}

fn help_target_subcommands(subs: &[CompletionSubSpec]) -> Vec<String> {
    let mut out = Vec::new();
    for s in subs {
        if s.name == "help" {
            continue;
        }
        out.push(s.name.clone());
        out.extend(s.aliases.iter().cloned());
    }
    out
}

fn render_bash_completions(global_opts: &[(String, bool)], subs: &[CompletionSubSpec]) -> String {
    let mut sub_words: Vec<String> = Vec::new();
    for s in subs {
        sub_words.push(s.name.clone());
        for a in &s.aliases {
            sub_words.push(a.clone());
        }
    }
    let help_subs = help_target_subcommands(subs).join(" ");
    let global_words: Vec<&str> = global_opts.iter().map(|(k, _)| k.as_str()).collect();
    let mut cases = String::new();
    for s in subs {
        let mut patterns = vec![s.name.clone()];
        patterns.extend(s.aliases.iter().cloned());
        let pat = patterns.join("|");
        let opt_words: Vec<&str> = s.opts.iter().map(|(k, _)| k.as_str()).collect();
        if s.name == "completions" {
            cases.push_str(&format!(
                "        {})\n            COMPREPLY=( $(compgen -W \"bash zsh fish powershell pwsh {}\" -- \"${{cur}}\") )\n            return 0\n            ;;\n",
                pat,
                opt_words.join(" ")
            ));
        } else if s.name == "help" {
            cases.push_str(&format!(
                "        {})\n            if [[ \"${{cur}}\" == -* ]]; then\n                COMPREPLY=( $(compgen -W \"{}\" -- \"${{cur}}\") )\n            else\n                COMPREPLY=( $(compgen -W \"{}\" -- \"${{cur}}\") )\n            fi\n            return 0\n            ;;\n",
                pat,
                opt_words.join(" "),
                help_subs
            ));
        } else {
            cases.push_str(&format!(
                "        {})\n            if [[ \"${{cur}}\" == -* ]]; then\n                COMPREPLY=( $(compgen -W \"{}\" -- \"${{cur}}\") )\n            else\n                _yacrypt_reply_paths -f \"\" \"${{cur}}\"\n            fi\n            return 0\n            ;;\n",
                pat,
                opt_words.join(" ")
            ));
        }
    }
    format!(
        "# bash completion for yacrypt\n\
_yacrypt_reply_paths() {{\n\
    local flag=\"$1\" prefix=\"$2\" word=\"$3\" line\n\
    if type compopt >/dev/null 2>&1; then\n\
        compopt -o filenames 2>/dev/null || true\n\
    fi\n\
    while IFS= read -r line; do\n\
        COMPREPLY+=(\"${{prefix}}${{line}}\")\n\
    done < <(compgen \"${{flag}}\" -- \"${{word}}\")\n\
}}\n\
_yacrypt() {{\n\
    local cur prev subcmd\n\
    COMPREPLY=()\n\
    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n\
    prev=\"\"\n\
    if [[ $COMP_CWORD -gt 0 ]]; then\n\
        prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"\n\
    fi\n\
    if [[ \"${{cur}}\" == \"=\" && \"${{prev}}\" == \"--keystore-dir\" ]]; then\n\
        _yacrypt_reply_paths -d \"\" \"\"\n\
        return 0\n\
    fi\n\
    if [[ \"${{prev}}\" == \"--keystore-dir\" ]]; then\n\
        _yacrypt_reply_paths -d \"\" \"${{cur}}\"\n\
        return 0\n\
    fi\n\
    if [[ \"${{prev}}\" == \"=\" && $COMP_CWORD -ge 2 && \"${{COMP_WORDS[COMP_CWORD-2]}}\" == \"--keystore-dir\" ]]; then\n\
        _yacrypt_reply_paths -d \"\" \"${{cur}}\"\n\
        return 0\n\
    fi\n\
    if [[ \"${{cur}}\" == --keystore-dir=* ]]; then\n\
        local dir_cur=\"${{cur#--keystore-dir=}}\"\n\
        if [[ \"${{COMP_WORDBREAKS}}\" == *\"=\"* ]]; then\n\
            _yacrypt_reply_paths -d \"\" \"${{dir_cur}}\"\n\
        else\n\
            _yacrypt_reply_paths -d \"--keystore-dir=\" \"${{dir_cur}}\"\n\
        fi\n\
        return 0\n\
    fi\n\
    subcmd=\"\"\n\
    local i=1\n\
    while [[ $i -lt $COMP_CWORD ]]; do\n\
        case \"${{COMP_WORDS[$i]}}\" in\n\
            --keystore-dir)\n\
                if [[ $((i + 1)) -lt $COMP_CWORD && \"${{COMP_WORDS[$((i + 1))]}}\" == \"=\" ]]; then\n\
                    i=$((i + 3))\n\
                else\n\
                    i=$((i + 2))\n\
                fi\n\
                continue\n\
                ;;\n\
            --keystore-dir=*|-*)\n\
                i=$((i + 1))\n\
                continue\n\
                ;;\n\
            *)\n\
                subcmd=\"${{COMP_WORDS[$i]}}\"\n\
                break\n\
                ;;\n\
        esac\n\
    done\n\
    if [[ -z \"${{subcmd}}\" ]]; then\n\
        if [[ \"${{cur}}\" == -* ]]; then\n\
            COMPREPLY=( $(compgen -W \"{global}\" -- \"${{cur}}\") )\n\
        else\n\
            COMPREPLY=( $(compgen -W \"{subs}\" -- \"${{cur}}\") )\n\
        fi\n\
        return 0\n\
    fi\n\
    case \"${{subcmd}}\" in\n\
{cases}        *)\n\
            _yacrypt_reply_paths -f \"\" \"${{cur}}\"\n\
            return 0\n\
            ;;\n\
    esac\n\
}}\n\
if type compopt >/dev/null 2>&1; then\n\
    complete -F _yacrypt yacrypt\n\
else\n\
    complete -o filenames -F _yacrypt yacrypt\n\
fi\n",
        global = global_words.join(" "),
        subs = sub_words.join(" "),
        cases = cases,
    )
}

fn render_zsh_completions(subs: &[CompletionSubSpec]) -> String {
    let help_subs = help_target_subcommands(subs).join(" ");
    let mut sub_entries = String::new();
    let mut sub_cases = String::new();
    for s in subs {
        let desc = s.about.replace(':', "\\:");
        sub_entries.push_str(&format!("        '{}:{}'\n", s.name, desc));
        for a in &s.aliases {
            sub_entries.push_str(&format!("        '{}:{}'\n", a, desc));
        }
        let mut patterns = vec![s.name.clone()];
        patterns.extend(s.aliases.iter().cloned());
        let pat = patterns.join("|");
        if s.name == "completions" {
            sub_cases.push_str(&format!(
                "                {})\n                    _arguments -s '(-h --help)'{{-h,--help}}'[Print help]' '--keystore-dir=:dir:_files -/' '1:shell:(bash zsh fish powershell pwsh)'\n                    ;;\n",
                pat
            ));
        } else if s.name == "help" {
            sub_cases.push_str(&format!(
                "                {})\n                    _arguments -s '(-h --help)'{{-h,--help}}'[Print help]' '--keystore-dir=:dir:_files -/' '1:subcommand:({})'\n                    ;;\n",
                pat, help_subs
            ));
        } else {
            let quoted_opts: Vec<String> = s
                .opts
                .iter()
                .map(|(o, takes_val)| {
                    if o == "--keystore-dir" {
                        "'--keystore-dir=:dir:_files -/'".to_string()
                    } else if *takes_val {
                        if o.starts_with("--") {
                            format!("'{}=:value:_files'", o)
                        } else {
                            format!("'{}+:value:_files'", o)
                        }
                    } else {
                        format!("'{}'", o)
                    }
                })
                .collect();
            sub_cases.push_str(&format!(
                "                {})\n                    _arguments -s {} '*:file:_files'\n                    ;;\n",
                pat,
                quoted_opts.join(" ")
            ));
        }
    }
    format!(
        "#compdef yacrypt\n\
_yacrypt() {{\n\
    local context state state_descr line\n\
    local -A opt_args\n\
    local -a subcommands\n\
    subcommands=(\n\
{sub_entries}    )\n\
    _arguments -C \\\n\
        '--keystore-dir=[Custom keystore directory]:dir:_files -/' \\\n\
        '(-h --help)'{{-h,--help}}'[Print help]' \\\n\
        '(-V --version)'{{-V,--version}}'[Print version]' \\\n\
        '1:subcommand:->subcmd' \\\n\
        '*::arg:->args'\n\
    case \"$state\" in\n\
        subcmd)\n\
            _describe -t commands 'yacrypt subcommand' subcommands\n\
            ;;\n\
        args)\n\
            case \"$line[1]\" in\n\
{sub_cases}            esac\n\
            ;;\n\
    esac\n\
}}\n\
if [ \"$funcstack[1]\" = \"_yacrypt\" ]; then\n\
    _yacrypt \"$@\"\n\
else\n\
    compdef _yacrypt yacrypt\n\
fi\n",
        sub_entries = sub_entries,
        sub_cases = sub_cases,
    )
}

fn render_fish_completions(subs: &[CompletionSubSpec]) -> String {
    let help_subs = help_target_subcommands(subs).join(" ");
    let mut out = String::from("# fish completion for yacrypt\n");
    out.push_str(
        "complete -c yacrypt -l keystore-dir -r -f -a '(__fish_complete_directories)' -d 'Custom keystore directory'\n",
    );
    for s in subs {
        out.push_str(&format!(
            "complete -c yacrypt -n '__fish_use_subcommand' -f -a '{}' -d '{}'\n",
            s.name, s.about
        ));
        for a in &s.aliases {
            out.push_str(&format!(
                "complete -c yacrypt -n '__fish_use_subcommand' -f -a '{}' -d '{}'\n",
                a, s.about
            ));
        }
        let cond = if s.aliases.is_empty() {
            format!("__fish_seen_subcommand_from {}", s.name)
        } else {
            format!("__fish_seen_subcommand_from {} {}", s.name, s.aliases.join(" "))
        };
        let no_files = matches!(s.name.as_str(), "completions" | "help");
        if s.name == "completions" {
            out.push_str(&format!(
                "complete -c yacrypt -n '{}' -f -a 'bash zsh fish powershell pwsh'\n",
                cond
            ));
        } else if s.name == "help" {
            out.push_str(&format!("complete -c yacrypt -n '{}' -f -a '{}'\n", cond, help_subs));
        }
        let no_files_flag = if no_files { " -f" } else { "" };
        for (opt, takes_val) in &s.opts {
            if opt == "--keystore-dir" {
                continue;
            }
            let req = if *takes_val { " -r" } else { "" };
            if let Some(long) = opt.strip_prefix("--") {
                out.push_str(&format!(
                    "complete -c yacrypt -n '{}'{} -l '{}'{}\n",
                    cond, no_files_flag, long, req
                ));
            } else if let Some(short) = opt.strip_prefix('-') {
                out.push_str(&format!(
                    "complete -c yacrypt -n '{}'{} -s '{}'{}\n",
                    cond, no_files_flag, short, req
                ));
            }
        }
    }
    out
}

fn render_powershell_completions(
    global_opts: &[(String, bool)],
    subs: &[CompletionSubSpec],
) -> String {
    let mut top_words: Vec<String> = global_opts.iter().map(|(k, _)| k.clone()).collect();
    for s in subs {
        top_words.push(s.name.clone());
        top_words.extend(s.aliases.iter().cloned());
    }
    let help_targets = help_target_subcommands(subs);
    let top_quoted: Vec<String> = top_words.into_iter().map(|w| format!("'{}'", w)).collect();
    let mut ps_cases = String::new();
    for s in subs {
        let mut names: Vec<String> = vec![format!("'{}'", s.name)];
        names.extend(s.aliases.iter().map(|a| format!("'{}'", a)));
        let mut cands: Vec<String> = s.opts.iter().map(|(k, _)| format!("'{}'", k)).collect();
        if s.name == "completions" {
            for sh in ["bash", "zsh", "fish", "powershell", "pwsh"] {
                cands.push(format!("'{}'", sh));
            }
        } else if s.name == "help" {
            for sub_name in &help_targets {
                cands.push(format!("'{}'", sub_name));
            }
        }
        ps_cases.push_str(&format!(
            "        {} {{ $candidates = @({}) }}\n",
            names.join(", "),
            cands.join(", ")
        ));
    }
    format!(
        "# PowerShell completion for yacrypt\n\
Register-ArgumentCompleter -Native -CommandName yacrypt -ScriptBlock {{\n\
    param($wordToComplete, $commandAst, $cursorPosition)\n\
    $unquotedWord = $wordToComplete.Trim(\"'\", '\"')\n\
    if ($unquotedWord -like '--keystore-dir=*') {{\n\
        $prefix = '--keystore-dir='\n\
        $dirPart = $unquotedWord.Substring($prefix.Length)\n\
        [System.Management.Automation.CompletionCompleters]::CompleteFilename($dirPart) |\n\
            Where-Object {{ $_.ResultType -eq 'ProviderContainer' }} |\n\
            ForEach-Object {{\n\
                $ct = $_.CompletionText.Trim(\"'\", '\"')\n\
                $full = if ($ct -match '\\s') {{ \"'$prefix$($ct -replace \"'\", \"''\")'\" }} else {{ \"$prefix$ct\" }}\n\
                [System.Management.Automation.CompletionResult]::new($full, $_.ListItemText, $_.ResultType, $_.ToolTip)\n\
            }}\n\
        return\n\
    }}\n\
    $prefixElements = @($commandAst.CommandElements | Where-Object {{ $_.Extent.EndOffset -lt $cursorPosition }})\n\
    $tokens = @($prefixElements | ForEach-Object {{ $_.Extent.Text.Trim(\"'\", '\"') }})\n\
    $prev = if ($tokens.Count -ge 2) {{ $tokens[$tokens.Count - 1] }} else {{ $null }}\n\
    if ($prev -eq '--keystore-dir' -or $prev -eq '-keystore-dir') {{\n\
        [System.Management.Automation.CompletionCompleters]::CompleteFilename($wordToComplete) |\n\
            Where-Object {{ $_.ResultType -eq 'ProviderContainer' }}\n\
        return\n\
    }}\n\
    $subcmd = $null\n\
    for ($i = 1; $i -lt $tokens.Count; $i++) {{\n\
        $tok = $tokens[$i]\n\
        if ($tok -eq '--keystore-dir' -or $tok -eq '-keystore-dir') {{ $i++; continue }}\n\
        if ($tok.StartsWith('--keystore-dir=')) {{ continue }}\n\
        if ($tok.StartsWith('-')) {{ continue }}\n\
        $subcmd = $tok\n\
        break\n\
    }}\n\
    if ($null -ne $subcmd -and $subcmd -ne 'help' -and $subcmd -ne 'completions' -and -not $wordToComplete.StartsWith('-')) {{\n\
        [System.Management.Automation.CompletionCompleters]::CompleteFilename($wordToComplete)\n\
        return\n\
    }}\n\
    $candidates = @({top})\n\
    switch ($subcmd) {{\n\
{cases}    }}\n\
    $candidates | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n\
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n\
    }}\n\
}}\n",
        top = top_quoted.join(", "),
        cases = ps_cases,
    )
}

pub fn render_completions_script(shell: CompletionShell) -> String {
    let (global_opts, subs) = collect_completion_specs();
    match shell {
        CompletionShell::Bash => render_bash_completions(&global_opts, &subs),
        CompletionShell::Zsh => render_zsh_completions(&subs),
        CompletionShell::Fish => render_fish_completions(&subs),
        CompletionShell::PowerShell => render_powershell_completions(&global_opts, &subs),
    }
}
