#!/bin/sh
# Frees the disk space of deleted images. The builder runs it between builds, never during one (an image that is being pushed could be damaged).
#   docker exec <registry container> orkest-registry-gc
set -eu
# The container's own REGISTRY_* settings would be read as configuration and stop the program; the entrypoint clears them for the server in the same way.
for name in $(env | sed -n 's/^\(REGISTRY_[A-Z_]*\)=.*/\1/p'); do unset "$name"; done
exec registry garbage-collect /tmp/orkest-registry-config.yml
