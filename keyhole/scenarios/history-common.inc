# Shared by the scenarios that act on an old version of an entry. Source it
# after setting KEYHOLE.

# version_at <vault> <uuid> <index>: the id of the version at <index> in the
# entry's history now; empty when there is none.
version_at() { "$KEYHOLE" history "$1" "$2" --ids | awk -v i="$3" '$1 == i && $2 ~ /:/ {print $2}'; }
