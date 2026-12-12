#!/usr/bin/env bash
# Build the exact OpenWrt packages revision and bake its NetBird APK into a guest.
set -euo pipefail
arch=${1:?usage: build-image.sh x86_64|arm64 OUTPUT_DIR}
output=${2:?output directory required}
release=${OPENWRT_RELEASE:?set OPENWRT_RELEASE to snapshot or a discovered stable X.Y.Z}
pr_number=${PR_NUMBER:?set PR_NUMBER to the resolved PR number}
packages_ref=${PACKAGES_REF:?set PACKAGES_REF to the resolved PR head SHA}
base_packages_ref=${BASE_PACKAGES_REF:-}
version_upgrade=${VERSION_UPGRADE:-false}
version_base_ref=${VERSION_BASE_REF:-}
[[ "$version_upgrade" == true || "$version_upgrade" == false ]] || exit 2
[[ "$version_upgrade" != true || -z "$base_packages_ref" ]] || { echo 'upgrade modes are mutually exclusive' >&2; exit 2; }
if [[ "$version_upgrade" == true ]]; then
  [[ "$release" == snapshot && "$version_base_ref" =~ ^[a-f0-9]{40}$ &&
     "${LIVE_MASTER_REF:-}" =~ ^[a-f0-9]{40}$ &&
     "${BASELINE_SOURCE:-}" =~ ^(live_master|explicit)$ ]] || {
    echo 'version upgrade needs pinned master snapshot and baseline provenance' >&2; exit 2;
  }
fi
[[ "$pr_number" =~ ^[1-9][0-9]{0,7}$ ]] || { echo 'invalid PR number' >&2; exit 2; }
[[ "$packages_ref" =~ ^[a-f0-9]{40}$ ]] || { echo 'PACKAGES_REF must be a full commit SHA' >&2; exit 2; }
[[ -z "$base_packages_ref" || "$base_packages_ref" =~ ^[a-f0-9]{40}$ ]] || { echo 'BASE_PACKAGES_REF must be a full commit SHA' >&2; exit 2; }
[[ "$release" == snapshot || "$release" =~ ^[0-9]{2,3}[.][0-9]{1,2}[.][0-9]{1,3}$ ]] || { echo 'unsupported OpenWrt release' >&2; exit 2; }
case "$arch" in
  x86_64) target=x86/64; sdk_target=x86-64; pattern='*ext4-combined.img.gz' ;;
  arm64) target=armsr/armv8; sdk_target=armsr-armv8; pattern='*ext4-combined-efi.img.gz' ;;
  *) echo "unsupported architecture: $arch" >&2; exit 2 ;;
esac
[[ $(uname -m) == x86_64 ]] || { echo 'SDK and ImageBuilder require an x86_64 build host' >&2; exit 1; }
for bin in curl git tar zstd make sha256sum; do command -v "$bin" >/dev/null || { echo "missing $bin" >&2; exit 1; }; done
mkdir -p "$output"; output=$(realpath "$output")
work=${RUNNER_TEMP:-"$output"}/openwrt-build-$arch
mkdir -p "$work"
repo="$work/packages"
if [[ -e "$repo" ]]; then echo "refusing existing checkout: $repo" >&2; exit 1; fi
git clone -q --filter=blob:none https://github.com/openwrt/packages.git "$repo"
git -C "$repo" fetch -q --no-tags origin "refs/pull/$pr_number/head"
[[ $(git -C "$repo" rev-parse FETCH_HEAD) == "$packages_ref" ]] || { echo 'PR head changed since resolution' >&2; exit 1; }
git -C "$repo" checkout -q --detach FETCH_HEAD
[[ $(git -C "$repo" rev-parse HEAD) == "$packages_ref" ]]
pkg_version=$(sed -nE 's/^PKG_VERSION:=([0-9]+\.[0-9]+\.[0-9]+)$/\1/p' "$repo/net/netbird/Makefile")
pkg_release=$(sed -nE 's/^PKG_RELEASE:=([0-9]+)$/\1/p' "$repo/net/netbird/Makefile")
[[ "$pkg_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$pkg_release" =~ ^[0-9]+$ ]] || {
  echo 'NetBird package version/release is not a single numeric value' >&2; exit 1;
}
printf '%s\n' "$pkg_version" > "$work/netbird-version"
printf '%s\n' "$pkg_release" > "$work/netbird-release"
if [[ "$version_upgrade" == true ]]; then
  [[ "$pkg_version" == "$CANDIDATE_PACKAGE_VERSION" && "$pkg_release" == "$CANDIDATE_PACKAGE_RELEASE" ]] || { echo 'candidate package changed after selection' >&2; exit 1; }
fi
if [[ "$release" == snapshot ]]; then
  base="https://downloads.openwrt.org/snapshots/targets/$target"
  prefix_release=''
else
  base="https://downloads.openwrt.org/releases/$release/targets/$target"
  prefix_release="$release-"
fi
curl -fsSL "$base/version.buildinfo" -o "$work/version.buildinfo"
curl -fsSL "$base/sha256sums" -o "$work/sha256sums"
for kind in sdk imagebuilder; do
  prefix="openwrt-$kind-$prefix_release$sdk_target"
  filename=$(curl -fsSL "$base/" | grep -oE "${prefix}"'[^"<>[:space:]]*Linux-x86_64[.]tar[.]zst' | sort -u | sed -n '1p')
  test -n "$filename"
  expected=$(awk -v n="*$filename" '$2==n {print $1}' "$work/sha256sums")
  test -n "$expected"
  printf '%s %s\n' "$filename" "$expected" > "$work/$kind.metadata"
  curl -fsSL --retry 3 "$base/$filename" -o "$work/$filename"
  echo "$expected  $work/$filename" | sha256sum -c -
  tar --use-compress-program=unzstd -xf "$work/$filename" -C "$work"
  dir="$work/${filename%.tar.zst}"
  [[ -d "$dir" ]]
  if [[ "$kind" == sdk ]]; then sdk=$dir; else ib=$dir; fi
done
printf 'src-link packages %s\n' "$repo" > "$sdk/feeds.conf"
(
  cd "$sdk"
  ./scripts/feeds update packages
  ./scripts/feeds install netbird
  make defconfig
  make -j2 package/feeds/packages/netbird/compile V=sc
)
package=$(find "$sdk/bin/packages" -type f -name "netbird-$pkg_version-r$pkg_release.apk" -print -quit)
test -s "$package"
if [[ -n "$base_packages_ref" || "$version_upgrade" == true ]]; then
  cp "$package" "$output/upgrade-netbird.apk"
  if [[ "$version_upgrade" == true ]]; then base_packages_ref=$version_base_ref; fi
  git -C "$repo" fetch -q --no-tags origin "$base_packages_ref"
  [[ $(git -C "$repo" rev-parse FETCH_HEAD) == "$base_packages_ref" ]] || { echo 'baseline SHA mismatch' >&2; exit 1; }
  git -C "$repo" checkout -q --detach "$base_packages_ref"
  base_version=$(sed -nE 's/^PKG_VERSION:=([0-9]+\.[0-9]+\.[0-9]+)$/\1/p' "$repo/net/netbird/Makefile")
  base_release=$(sed -nE 's/^PKG_RELEASE:=([0-9]+)$/\1/p' "$repo/net/netbird/Makefile")
  if [[ "$version_upgrade" == true ]]; then
    [[ "$base_version" == "$BASE_PACKAGE_VERSION" && "$base_release" == "$BASE_PACKAGE_RELEASE" ]] || { echo 'baseline changed after selection' >&2; exit 1; }
    [[ "$(printf '%s\n' "$base_version" "$pkg_version" | sort -V | sed -n '1p')" == "$base_version" && "$base_version" != "$pkg_version" ]] || { echo 'candidate version is not newer' >&2; exit 1; }
    printf '%s\n' "$base_version" > "$work/baseline-version"
    printf '%s\n' "$base_release" > "$work/baseline-release"
  else
    [[ "$base_version" == "$pkg_version" && $((base_release + 1)) -eq "$pkg_release" ]] || {
      echo 'conffile upgrade requires the same version and a one-step package release bump' >&2; exit 1;
    }
  fi
  (
    cd "$sdk"
    make package/feeds/packages/netbird/clean
    make -j2 package/feeds/packages/netbird/compile V=sc
  )
  package=$(find "$sdk/bin/packages" -type f -name "netbird-$base_version-r$base_release.apk" -print -quit)
  test -s "$package"
  cp "$package" "$output/netbird-$base_version-r$base_release.apk"
  package="$output/netbird-$base_version-r$base_release.apk"
fi
if [[ "$version_upgrade" == true ]]; then
  sha256sum "$package" > "$output/baseline-netbird.apk.sha256"
  sha256sum "$output/upgrade-netbird.apk" > "$output/netbird.apk.sha256"
else
  sha256sum "$package" > "$output/netbird.apk.sha256"
fi
# ImageBuilder has its own APK v3 signer and cannot consume the SDK signature
# blindly. Copy only the verified package; the original remains untouched.
repo_dir="$ib/local-repository"
mkdir "$repo_dir"
cp "$package" "$repo_dir/"
key="$ib/keys/sdk-public-key.pem"
test ! -e "$key"
cp "$sdk/public-key.pem" "$key"
restore() {
  if [[ -f "$ib/repositories.upstream" ]]; then mv -f "$ib/repositories.upstream" "$ib/repositories"; fi
  rm -f "$key"
}
trap restore EXIT
apk="$ib/staging_dir/host/bin/apk"
"$apk" adbsign --allow-untrusted --reset-signatures --sign-key "$sdk/private-key.pem" "$repo_dir"/netbird-*.apk
if [[ "$version_upgrade" == true ]]; then
  printf '%s\n' "$repo_dir/netbird-$base_version-r$base_release.apk" > "$work/baked-baseline-apk.path"
fi
"$apk" --keys-dir "$ib/keys" mkndx --sign-key "$sdk/private-key.pem" --output "$repo_dir/packages.adb" "$repo_dir"/netbird-*.apk
cp "$ib/repositories" "$ib/repositories.upstream"
{ printf 'file://%s/packages.adb\n' "$repo_dir"; cat "$ib/repositories.upstream"; } > "$ib/repositories"
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# Select the package built above, not a newer NetBird from the upstream feed.
image_version=$pkg_version image_release=$pkg_release
if [[ "$version_upgrade" == true || -n "$base_packages_ref" ]]; then
  image_version=$base_version image_release=$base_release
fi
# Snapshot ImageBuilder resets version constraints per token; stable 25.12
# propagates a pinned token's version to every subsequent default package.
# Stable uses an unversioned request and rejects a different installed version.
if [[ "$release" == snapshot ]]; then
  image_packages="netbird=$image_version-r$image_release wget coreutils-timeout kmod-wireguard kmod-tun kmod-fs-9p kmod-9pnet kmod-9pvirtio python3-light"
else
  image_packages='netbird wget coreutils-timeout kmod-wireguard kmod-tun kmod-fs-9p kmod-9pnet kmod-9pvirtio python3-light'
fi
if [[ "$version_upgrade" == true ]]; then image_packages+=' jsonfilter'; fi
image_args=(
  image
  "PACKAGES=$image_packages"
  "FILES=$root/image-overlay"
)
# The upgrade case stages r2 alongside the installed r1 package.  The default
# x86 image is too small for that transaction, so enlarge only this test image.
if [[ "$version_upgrade" == true ]]; then image_args+=(ROOTFS_PARTSIZE=512)
elif [[ -n "$base_packages_ref" ]]; then image_args+=(ROOTFS_PARTSIZE=256); fi
make -C "$ib" "${image_args[@]}"
# Both snapshot and stable keep the installed APK DB under TARGET_DIR. Ask the
# checksum-verified ImageBuilder for that root; stable has no image_manifest.
# GNU make, not the shell, must expand $(TARGET_DIR) in the --eval recipe.
# shellcheck disable=SC2016
target_dir=$(make -C "$ib" --no-print-directory -s \
  --eval='print-target-dir:;@printf "%s\n" "$(TARGET_DIR)"' print-target-dir)
python3 "$root/verify-image-inventory.py" "$ib" "$target_dir" "$image_version" "$image_release"
image=$(find "$ib/bin/targets" -type f -name "$pattern" -print -quit)
test -s "$image"
cp "$image" "$output/guest.img.gz"
sha256sum "$output/guest.img.gz" > "$output/guest.img.gz.sha256"
BUILD_WORK="$work" BUILD_OUTPUT="$output" TARGET_URL="$base" GUEST_ARCH="$arch" \
  VERSION_BASE_REF="$version_base_ref" \
  python3 "$root/provenance.py"
printf 'BUILT target=%s packages_ref=%s image=%s\n' "$target" "$packages_ref" "$output/guest.img.gz"
