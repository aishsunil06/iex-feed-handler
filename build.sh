#!/bin/sh
# Portable MinGW lives outside the repo, so put it on PATH here rather than
# asking every contributor to edit their shell profile.
TOOLCHAIN="/c/Users/HP/toolchains/mingw64/bin"
if [ -d "$TOOLCHAIN" ]; then PATH="$TOOLCHAIN:$PATH"; export PATH; fi
exec mingw32-make "$@"
