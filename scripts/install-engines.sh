#!/usr/bin/env bash
# Install the pinned v1 scanner binaries. Checksums are the upstream release digests.
set -euo pipefail

prefix="/usr/local"
if [[ "${1:-}" == "--prefix" ]]; then
  prefix="${2:?prefix path required}"
  shift 2
fi

bin_dir="${prefix}/bin"
lic_dir="${prefix}/share/agentguard/licenses"
mkdir -p "${bin_dir}" "${lic_dir}/cfgaudit" "${lic_dir}/trivy"

work="$(mktemp -d)"
cleanup() {
  rm -rf "${work}"
}
trap cleanup EXIT

download() {
  local url="$1"
  local dest="$2"
  local sha="$3"
  curl --fail --location --retry 3 --retry-delay 2 --output "${dest}" "${url}"
  echo "${sha}  ${dest}" | sha256sum -c -
}

install_from_archive() {
  local archive="$1"
  local name="$2"
  local dest="${work}/extract-${name}"
  mkdir -p "${dest}"
  tar -xzf "${archive}" -C "${dest}"
  local found=""
  found="$(find "${dest}" -type f -name "${name}" -print -quit)"
  if [[ -z "${found}" ]]; then
    echo "missing ${name} in ${archive}" >&2
    exit 1
  fi
  install -m 0755 "${found}" "${bin_dir}/${name}"
}

download "https://github.com/cfgaudit/cfgaudit/releases/download/v1.24.0/cfgaudit_1.24.0_linux_amd64.tar.gz" \
  "${work}/cfgaudit.tar.gz" \
  "34a39ba4c13bc07561883f0b8255599ca98a91ef8a34eab97166edbfe1a8034c"
download "https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz" \
  "${work}/zizmor.tar.gz" \
  "3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43"
download "https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz" \
  "${work}/actionlint.tar.gz" \
  "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"
download "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz" \
  "${work}/trivy.tar.gz" \
  "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
download "https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86" \
  "${work}/opengrep" \
  "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"

install_from_archive "${work}/cfgaudit.tar.gz" cfgaudit
install_from_archive "${work}/zizmor.tar.gz" zizmor
install_from_archive "${work}/actionlint.tar.gz" actionlint
install_from_archive "${work}/trivy.tar.gz" trivy
install -m 0755 "${work}/opengrep" "${bin_dir}/opengrep"

cfgaudit_license="$(find "${work}/extract-cfgaudit" -type f -name LICENSE -print -quit)"
trivy_license="$(find "${work}/extract-trivy" -type f -name LICENSE -print -quit)"
if [[ -n "${cfgaudit_license}" ]]; then
  install -m 0644 "${cfgaudit_license}" "${lic_dir}/cfgaudit/LICENSE"
fi
if [[ -n "${trivy_license}" ]]; then
  install -m 0644 "${trivy_license}" "${lic_dir}/trivy/LICENSE"
fi
curl --fail --location --retry 3 --output "${lic_dir}/trivy/NOTICE" \
  "https://raw.githubusercontent.com/aquasecurity/trivy/v0.77.0/NOTICE"

echo "installed cfgaudit zizmor actionlint opengrep trivy into ${bin_dir}"
