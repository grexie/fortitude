#!/usr/bin/env bash
set -euo pipefail

# Fortitude v0.8.7 Testnet (Chain 4314) — Low-Resource AWS ECS Fargate + Public Requester-Pays S3 Bootstrap
#
# Topology:
#   1. Public Requester-Pays S3 archive bucket (`testnet-maranaia`)
#   2. Root consensus validators on ECS Fargate (ARM64, `--role validator --stateless --chain-id 4314`, PUBLIC RPC OFF)
#   3. Public rate-limited RPC + Testnet Faucet on ECS Fargate (`rpc-testnet-maranaia.fortitude.grexie.com`)

REGION="${AWS_REGION:-eu-west-2}"
CLUSTER="${ECS_CLUSTER:-fortitude-testnet-maranaia}"
BUCKET="${FORT_ARCHIVE_S3_BUCKET:-testnet-maranaia}"
ECR_REPO="${FORT_ECR_REPO:-fortitude-node}"

echo "==> 1. Creating public Requester-Pays S3 archive bucket: s3://${BUCKET} (${REGION})"
aws s3api create-bucket \
  --bucket "$BUCKET" \
  --region "$REGION" \
  --create-bucket-configuration "LocationConstraint=${REGION}" 2>/dev/null || true

aws s3api put-bucket-request-payment \
  --bucket "$BUCKET" \
  --request-payment-configuration '{"Payer":"Requester"}'

aws s3api put-public-access-block \
  --bucket "$BUCKET" \
  --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=false,RestrictPublicBuckets=false"

aws s3api put-bucket-policy \
  --bucket "$BUCKET" \
  --policy "file://$(dirname "$0")/s3-requester-pays.json"

echo "==> 2. Ensuring CloudWatch log group & ECR repository"
aws logs create-log-group --log-group-name "/ecs/fortitude-testnet-maranaia" --region "$REGION" 2>/dev/null || true
aws ecr create-repository --repository-name "$ECR_REPO" --region "$REGION" 2>/dev/null || true

echo "==> 3. Ensuring ECS Fargate cluster: ${CLUSTER}"
aws ecs create-cluster --cluster-name "$CLUSTER" --region "$REGION" >/dev/null

echo "✓ Base AWS infrastructure ready for Fortitude v0.8.7 Testnet (Chain 4314)."
echo "  Build & push linux/arm64 image from parent directory containing fort/ and solid-wasm/:"
echo "  docker buildx build --platform linux/arm64 --build-arg SOLID_WASM_GIT_SHA=\$(git -C solid-wasm rev-parse HEAD) -f fort/deploy/ecs-fargate/Dockerfile -t <ACCOUNT>.dkr.ecr.${REGION}.amazonaws.com/${ECR_REPO}:v0.8.7 --push ."
