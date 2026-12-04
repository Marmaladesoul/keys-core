#!/usr/bin/env bash
#
# Scenario: Lost or Stolen re-keys the vault the account indexes, and the
# device kept takes the re-key up under the new identity; the removed
# device is left on the old document with nothing new. The removal
# scenario's steps, with Lost or Stolen as the move.

MOVE=lost-or-stolen exec "$(dirname "$0")/sync-lifecycle-rekey.sh"
