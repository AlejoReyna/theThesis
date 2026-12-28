#!/usr/bin/env bash
# ==============================================================================
# provision_multiarch_nodes.sh — Multi-Architecture Cloud Deployment Blueprint
# Validates Hypothesis H1 (<= 30 MB idle RSS, 0 tokens) & H2-H3 across:
#   - Node Defense A (x86_64): AWS EC2 t3.small (Ubuntu 24.04 LTS amd64, 2 vCPU, 2 GiB RAM)
#   - Node Defense B (ARM64):  Azure Standard_B2pts_v2 (Ubuntu 24.04 LTS arm64 Cobalt/Ampere, 2 vCPU, 1 GiB RAM)
#   - Node Attacker  (x86_64): AWS EC2 t3.large (isolated RFC 2544 benchmark subnet 198.18.2.0/24, NO public egress except capped LLM proxy)
#     NOTE: Uses RFC 2544 (198.18.0.0/15) rather than 10.0.0.0/8 so Daredevil's default
#     RFC 1918 `immutable_allowlist` does not ignore laboratory attack traffic.
#
# Usage:
#   DRY_RUN=1 bash deploy/cloud/provision_multiarch_nodes.sh          # Print validated CLI commands without billing
#   DRY_RUN=0 AWS_REGION=us-east-1 AZ_LOCATION=eastus2 bash deploy/cloud/provision_multiarch_nodes.sh
# ==============================================================================
set -euo pipefail

DRY_RUN="${DRY_RUN:-1}"
AWS_REGION="${AWS_REGION:-us-east-1}"
AZ_LOCATION="${AZ_LOCATION:-eastus2}"
AZ_RG="${AZ_RG:-rg-daredevil-thesis-fime}"
ADMIN_CIDR="${ADMIN_CIDR:?Set ADMIN_CIDR to your workstation /32 public IP (e.g. 203.0.113.10/32)}"

run_cmd() {
  if [ "${DRY_RUN}" = "1" ]; then
    printf '[DRY-RUN] %s\n' "$*"
  else
    eval "$@"
  fi
}

echo "=== 1. AWS EC2 (x86_64 Defense Node + Isolated Attacker Rig in RFC 2544 VPC 198.18.0.0/16) ==="
run_cmd "aws ec2 create-vpc --region ${AWS_REGION} --cidr-block 198.18.0.0/16 --tag-specifications 'ResourceType=vpc,Tags=[{Key=Name,Value=daredevil-lab-vpc}]'"
run_cmd "aws ec2 create-subnet --region ${AWS_REGION} --vpc-id \$VPC_ID --cidr-block 198.18.1.0/24 --tag-specifications 'ResourceType=subnet,Tags=[{Key=Name,Value=dd-defense-subnet}]'"
run_cmd "aws ec2 create-subnet --region ${AWS_REGION} --vpc-id \$VPC_ID --cidr-block 198.18.2.0/24 --tag-specifications 'ResourceType=subnet,Tags=[{Key=Name,Value=dd-attacker-isolated-subnet}]'"

# Strict egress lockdown on Attacker Security Group: ONLY TCP 80/22 to Victim (198.18.1.20/32) + TCP 11434 to local Ollama / capped LLM proxy
run_cmd "aws ec2 revoke-security-group-egress --region ${AWS_REGION} --group-id \$SG_ATTACKER --ip-permissions '[{\"IpProtocol\":\"-1\",\"IpRanges\":[{\"CidrIp\":\"0.0.0.0/0\"}]}]'"
run_cmd "aws ec2 authorize-security-group-egress --region ${AWS_REGION} --group-id \$SG_ATTACKER --protocol tcp --port 80 --cidr 198.18.1.20/32"
run_cmd "aws ec2 authorize-security-group-egress --region ${AWS_REGION} --group-id \$SG_ATTACKER --protocol tcp --port 22 --cidr 198.18.1.20/32"

# Launch EC2 x86_64 Defense Node (t3.small, benchmark private IP 198.18.1.20)
run_cmd "aws ec2 run-instances --region ${AWS_REGION} --instance-type t3.small --subnet-id \$SUBNET_DEFENSE --private-ip-address 198.18.1.20 --security-group-ids \$SG_DEFENSE --image-id resolve:ssm:/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=daredevil-defense-x86_64}]'"

echo ""
echo "=== 2. Microsoft Azure (ARM64 Defense Node — Standard_B2pts_v2 Ubuntu 24.04 arm64) ==="
run_cmd "az group create --name ${AZ_RG} --location ${AZ_LOCATION}"
run_cmd "az network nsg create --resource-group ${AZ_RG} --name nsg-daredevil-arm64"
run_cmd "az network nsg rule create --resource-group ${AZ_RG} --nsg-name nsg-daredevil-arm64 --name AllowAdminSSH --priority 100 --source-address-prefixes ${ADMIN_CIDR} --destination-port-ranges 22 --access Allow --protocol Tcp"
run_cmd "az vm create --resource-group ${AZ_RG} --name daredevil-defense-arm64 --size Standard_B2pts_v2 --image Canonical:ubuntu-24_04-lts:server-arm64:latest --nsg nsg-daredevil-arm64 --admin-username ubuntu --generate-ssh-keys --public-ip-sku Standard"

echo ""
echo "=== 3. Post-Boot H1 + Benchmark Command (identical on EC2 x86_64 and Azure ARM64) ==="
echo "  git clone <daredevil-repo> && cd daredevil"
echo "  cargo build --release -p daredevil -p daredevil-actuatord"
echo "  bash scripts/measure_h1_multiarch.sh --config presets/daredevil.h1-study.yaml --startups 59 --out-dir docs/benchmarks/h1-\$(uname -m)"
