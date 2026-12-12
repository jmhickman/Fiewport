#!/usr/bin/env bash
#
# Pack Fiewport in Release and publish it to nuget.org.
#
#   ./publish.sh                 pack and push
#   ./publish.sh --dry-run       run every check and pack, but do not push
#   ./publish.sh --allow-dirty   publish even with uncommitted changes
#   ./publish.sh --force         publish even if this version is already on nuget.org
#
# Requires NUGET_API_KEY in the environment. Use a key on nuget.org scoped to
# the Fiewport package id only, so a leaked key cannot touch your other packages.
#
set -euo pipefail

cd "$(dirname "$0")"

PROJECT="Fiewport.fsproj"
PACKAGE_ID="Fiewport"
PACKAGE_ID_LC="fiewport"   # the flatcontainer index is case-sensitive and lowercase
OUT_DIR="artifacts"
SOURCE="https://api.nuget.org/v3/index.json"
FLATCONTAINER="https://api.nuget.org/v3-flatcontainer"

die() { echo "error: $*" >&2; exit 1; }

DRY_RUN=0
ALLOW_DIRTY=0
FORCE=0
for arg in "$@"; do
    case "$arg" in
        --dry-run)     DRY_RUN=1 ;;
        --allow-dirty) ALLOW_DIRTY=1 ;;
        --force)       FORCE=1 ;;
        -h|--help)    sed -n '3,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)            die "unknown option: $arg (try --help)" ;;
    esac
done

# NuGet.config declares a ./packages source that is not in git; restore fails
# with NU1301 if the directory is missing.
mkdir -p packages

VERSION=$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$PROJECT")
[ -n "$VERSION" ] || die "could not read <Version> from $PROJECT"

echo "project: $PROJECT"
echo "version: $VERSION"

# Fail before doing any work, not halfway through.
if [ "$DRY_RUN" -eq 0 ]; then
    [ -n "${NUGET_API_KEY:-}" ] \
        || die "NUGET_API_KEY is not set; export an API key scoped to the $PACKAGE_ID package id"
fi

# The nupkg should correspond to a commit someone else can check out.
if [ "$ALLOW_DIRTY" -eq 0 ]; then
    DIRTY=$(git status --porcelain --untracked-files=no)
    if [ -n "$DIRTY" ]; then
        echo "error: working tree has uncommitted changes; commit them or pass --allow-dirty" >&2
        echo "$DIRTY" >&2
        exit 1
    fi
fi

# Versions on nuget.org are immutable; a re-push of an existing one just fails late.
if [ "$FORCE" -eq 0 ]; then
    if curl -fsSL "$FLATCONTAINER/$PACKAGE_ID_LC/index.json" | grep -q "\"$VERSION\""; then
        die "$PACKAGE_ID $VERSION is already published on nuget.org; bump <Version> or pass --force"
    fi
fi

echo "packing..."
rm -rf "$OUT_DIR"
dotnet pack "$PROJECT" -c Release -p:ContinuousIntegrationBuild=true -o "$OUT_DIR"

NUPKG="$OUT_DIR/$PACKAGE_ID.$VERSION.nupkg"
[ -f "$NUPKG" ] || die "expected $NUPKG to exist after pack"
echo "packed:  $NUPKG ($(stat -c%s "$NUPKG") bytes)"

if [ "$DRY_RUN" -eq 1 ]; then
    echo "dry run: stopping before push"
    exit 0
fi

echo "pushing to $SOURCE ..."
dotnet nuget push "$NUPKG" --source "$SOURCE" --api-key "$NUGET_API_KEY" --skip-duplicate

echo "pushed $PACKAGE_ID $VERSION. nuget.org indexing can take a few minutes before it"
echo "shows up in search; the package itself is installable sooner."
