#!/usr/bin/env bash
#
# Scenario: Lost or Stolen keeps a device but leaves it out of the vault's
# re-key; the lost device is shut out all the same, and switching the vault
# on for the device kept brings it level under the account's new keys.
# sync-lifecycle-leave-out.sh's steps, with Lost or Stolen as the move.

MOVE=lost-or-stolen exec "$(dirname "$0")/sync-lifecycle-leave-out.sh"
