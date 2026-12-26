# Installs gh, and sets git and gh up for the bot. Run at each start, after base.sh: a second run changes nothing.
# $1: gh's version, $2 and $3: the checksum of its x64 and arm64 archives, $4 and $5: the bot's name and address for its commits.
set -euo pipefail
case $(uname -m) in
x86_64) platform=linux_amd64 sum=$2 ;;
aarch64 | arm64) platform=linux_arm64 sum=$3 ;;
*) echo "gh has no program for this machine" >&2; exit 1 ;;
esac
# The archive is kept, so that the next start checks what it holds and not only that a program is there.
archive=$HOME/.local/share/gh/$1/gh.tar.gz
pinned() { [ -f "$1" ] && echo "$sum  $1" | sha256sum -c --status; }
if ! pinned "$archive"; then
    mkdir -p "$(dirname "$archive")"
    new=$(mktemp "$archive.XXXXXX")
    trap 'rm -f "$new"' EXIT
    curl -fsSL --retry 3 --connect-timeout 20 -o "$new" "https://github.com/cli/cli/releases/download/v$1/gh_$1_$platform.tar.gz"
    pinned "$new" || { echo "the download of gh $1 does not match its checksum" >&2; exit 1; }
    mv -f "$new" "$archive"
fi
tar -xzf "$archive" --no-same-owner --strip-components=2 -C "$(dirname "$archive")" "gh_$1_$platform/bin/gh"
mkdir -p "$HOME/.local/bin"
ln -sfn "$(dirname "$archive")/gh" "$HOME/.local/bin/gh"

# gh does nothing without a token: the proxy puts the real one in its place. base.sh writes this file anew at each start.
echo 'export GH_TOKEN=placeholder-of-the-proxy GH_NO_UPDATE_NOTIFIER=1' | sudo tee -a /etc/keyless-agent-vm.sh > /dev/null
# Another account of the bot's replaces the one before it, and nothing that the agent chose itself.
case $(git config --global user.email || true) in
"" | *+*@users.noreply.github.com)
    git config --global user.name "$4"
    git config --global user.email "$5"
    ;;
esac
