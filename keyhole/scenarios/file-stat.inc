# Sourced by scenarios that check whether a file was rewritten.

# When $1 was last written, and its size. GNU's form goes first: a BSD stat
# refuses it and prints nothing, while GNU's reads BSD's `-f` as the file
# system's status and prints that, free space and all, before failing.
file_stat() { stat -c '%Y %s' "$1" 2>/dev/null || stat -f '%m %z' "$1"; }
