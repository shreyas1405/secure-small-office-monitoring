#!/usr/bin/env bash
# Check the generated files in the real engines, using Docker: ./firewall/validate.sh suricata|nftables|terraform
# Nothing is applied and no cloud account is used. Only Terraform needs the network, to download providers.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1  # Git Bash on Windows would rewrite container paths
repo=$(pwd -W 2>/dev/null || pwd)
python=${PYTHON:-python3}

suricata() {
  local image=jasonish/suricata:8.0.9 out
  mkdir -p .validate && out=$repo/.validate
  "$python" generate_lab_pcap.py .validate
  for lab in clean violations; do
    rm -rf ".validate/$lab" && mkdir -p ".validate/$lab" && chmod 777 ".validate/$lab"
    docker run --rm --network none --memory 700m -v "$repo:/repo:ro" -v "$out/$lab:/out" --entrypoint suricata "$image" \
      -S /repo/firewall/local.rules -r "/repo/.validate/synthetic_$lab.pcap" -l /out --init-errors-fatal
  done
  "$python" firewall/check_suricata.py .validate
}

nftables() {
  docker build -q -t office-nft-lab - >/dev/null <<'DOCKERFILE'
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nftables iproute2 iputils-ping && rm -rf /var/lib/apt/lists/*
DOCKERFILE
  docker run --rm --network none --memory 300m --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined --sysctl net.ipv4.ip_forward=1 \
    -v "$repo:/repo:ro" office-nft-lab python -B /repo/firewall/nft_lab.py
}

terraform() {
  for cloud in gcp aws; do
    docker run --rm --memory 1g -v "$repo/firewall/terraform/$cloud:/src:ro" --entrypoint sh hashicorp/terraform:1.17.3 -c '
      set -e; terraform fmt -check -diff /src; cp -r /src /tmp/w; cd /tmp/w
      terraform init -backend=false -input=false >/tmp/init.log || { cat /tmp/init.log; exit 1; }
      terraform validate; terraform providers | grep "provider\["'
  done
}

"${1:?usage: validate.sh suricata|nftables|terraform}"
