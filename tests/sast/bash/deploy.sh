#!/bin/bash
set -eu

target="$1"
action="${2:-status}"

run_remote() {
    local host="$1"
    shift
    # ruleid: shell-ssh-host-key-disabled
    ssh -o StrictHostKeyChecking=no "deploy@$host" "$@"
    # ok: shell-ssh-host-key-disabled
    ssh -o StrictHostKeyChecking=yes "deploy@$host" "$@"
}

# ruleid: shell-ssh-host-key-disabled
scp -o UserKnownHostsFile=/dev/null release.tgz "deploy@$target:/srv/releases/"
# ruleid: shell-ssh-host-key-disabled
export GIT_SSH_COMMAND="ssh -o StrictHostKeyChecking=no"
# ok: shell-ssh-host-key-disabled
rsync -az -e "ssh -o UserKnownHostsFile=/etc/deploy/known_hosts" build/ "deploy@$target:/srv/app/"

# ruleid: shell-eval-injection
eval "$action"
# ruleid: shell-eval-injection
eval $action
# ok: shell-eval-injection
eval "export DEPLOY_${target}=1"
# ok: shell-eval-injection
eval "$(ssh-agent -s)"
# ok: shell-eval-injection
eval 'last_arg=${@: -1}'
# ok: shell-eval-injection
printf -v "DEPLOY_TARGET" '%s' "$target"

# ruleid: shell-world-writable-permissions
chmod 777 /srv/app/uploads
# ruleid: shell-world-writable-permissions
chmod -R a+w /srv/app/cache
# ruleid: shell-world-writable-permissions
chmod u+x,o+w /srv/app/bin/run
# ok: shell-world-writable-permissions
chmod 755 /srv/app/bin/run
# ok: shell-world-writable-permissions
chmod 1777 /srv/shared/tmp
# ok: shell-world-writable-permissions
chmod +x /srv/app/bin/run

# ruleid: shell-insecure-temp-file
lock=$(mktemp -u /tmp/deploy.XXXXXX)
# ok: shell-insecure-temp-file
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
run_remote "$target" systemctl restart app
echo "$lock" > /dev/null
