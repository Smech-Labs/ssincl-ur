% PKG-COMPLETION(1)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

pkg-completion - print a shell completion script

# SYNOPSIS

`pkg completion` *shell*

# DESCRIPTION

Prints a completion script for *shell* on stdout. Nothing is installed;
redirect it where your shell expects it.

*shell* is one of `bash`, `zsh`, `fish`, `elvish`, `powershell`.

The script is generated from the command definition, so it always matches the
binary that produced it. Regenerate it after upgrading `pkg`.

Completion covers subcommands, aliases and flags. It does not complete package
names, which would require querying the repository chain on every keystroke.

# OPTIONS

No command-specific options.

# EXAMPLES

## bash, system-wide

    pkg completion bash > /usr/share/bash-completion/completions/pkg

## bash, for one user

    mkdir -p ~/.local/share/bash-completion/completions
    pkg completion bash > ~/.local/share/bash-completion/completions/pkg

## bash, in the current shell only

    source <(pkg completion bash)

## zsh, system-wide

    pkg completion zsh > /usr/share/zsh/site-functions/_pkg

## zsh, for one user

    mkdir -p ~/.zfunc
    pkg completion zsh > ~/.zfunc/_pkg

With `fpath=(~/.zfunc $fpath)` before `compinit` in *~/.zshrc*.

## fish

    pkg completion fish > ~/.config/fish/completions/pkg.fish

## elvish

    pkg completion elvish > ~/.config/elvish/lib/pkg.elv

## Regenerating after an upgrade

    pkg upgrade pkg-cli
    pkg completion bash > /usr/share/bash-completion/completions/pkg

## Checking what was generated

    pkg completion bash | head -20
    pkg completion bash | wc -l

## In a package recipe or an image bake

    install -Dm0644 <(pkg completion bash) \
        "$DESTDIR/usr/share/bash-completion/completions/pkg"
    install -Dm0644 <(pkg completion zsh) \
        "$DESTDIR/usr/share/zsh/site-functions/_pkg"

# EXIT STATUS

0 on success. 1 when *shell* is not one of the supported values.

# SEE ALSO

pkg(1)
