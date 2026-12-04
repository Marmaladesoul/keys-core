#!/usr/bin/env bash
#
# Scenario: removing a device re-keys a vault the account identity key
# alone moved, beforehand, to a document nobody syncs it on: the removal
# proves the move from the document the remaining devices still sync it
# on, and they take it up. sync-lifecycle-rekey.sh with UNPROVEN=1.

UNPROVEN=1 exec "$(dirname "$0")/sync-lifecycle-rekey.sh"
