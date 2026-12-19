#!/usr/bin/env bash
# Install the official Grok Build CLI for the local Docker image.
# The production Railway image does not run this script.
set -euo pipefail

prefix="/usr/local"
version="${GROK_CLI_VERSION:-2.0.25}"
if [[ "${1:-}" == "--prefix" ]]; then
  prefix="${2:?prefix path required}"
  shift 2
fi
if [[ "${1:-}" == "--version" ]]; then
  version="${2:?version required}"
  shift 2
fi

if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "invalid Grok CLI version ${version}" >&2
  exit 1
fi

bin_dir="${prefix}/bin"
mkdir -p "${bin_dir}"

work="$(mktemp -d)"
cleanup() {
  rm -rf "${work}"
}
trap cleanup EXIT

install_home="${work}/home"
mkdir -p "${install_home}"
curl --fail --location --retry 3 --output "${work}/install.sh" \
  "https://x.ai/cli/unified/install.sh"
HOME="${install_home}" GROK_HOME="${install_home}/.grok" bash "${work}/install.sh" "${version}"

grok_link="${install_home}/.local/bin/grok"
if [[ ! -e "${grok_link}" ]]; then
  grok_link="${install_home}/.grok/bin/grok"
fi
if [[ ! -e "${grok_link}" ]]; then
  echo "missing grok binary after install" >&2
  exit 1
fi

resolved="$(readlink -f "${grok_link}")"
install -m 0755 "${resolved}" "${bin_dir}/grok"
"${bin_dir}/grok" version >/dev/null
echo "installed grok ${version} into ${bin_dir}"
