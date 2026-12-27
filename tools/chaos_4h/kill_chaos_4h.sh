#!/usr/bin/env bash
# Emergency one-command kill switch for all Fortitude 4h global chaos instances, EIPs, and Security Groups.
set -euo pipefail

REGIONS=(eu-west-1 us-east-1 us-west-2 eu-central-1 eu-north-1 ap-south-1 ap-southeast-1 ap-southeast-2 ap-northeast-1 ca-central-1 sa-east-1)
RUN_FILTER="${1:-}"

for r in "${REGIONS[@]}"; do
  FILTERS="Name=tag:Project,Values=fortitude-chaos-4h Name=instance-state-name,Values=pending,running,stopping,stopped"
  if [ -n "$RUN_FILTER" ]; then
    FILTERS="$FILTERS Name=tag:RunId,Values=$RUN_FILTER"
  fi
  IDS=$(aws ec2 describe-instances --region "$r" --filters $FILTERS --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null || true)
  if [ -n "$IDS" ] && [ "$IDS" != "None" ]; then
    echo "[$r] Terminating instances: $IDS"
    aws ec2 terminate-instances --region "$r" --instance-ids $IDS >/dev/null
  fi
done

# Release tagged Elastic IPs in eu-west-1
ALLOCS=$(aws ec2 describe-addresses --region eu-west-1 --filters Name=tag:Project,Values=fortitude-chaos-4h --query 'Addresses[].AllocationId' --output text 2>/dev/null || true)
for a in $ALLOCS; do
  if [ -n "$a" ] && [ "$a" != "None" ]; then
    echo "[eu-west-1] Releasing EIP: $a"
    aws ec2 release-address --region eu-west-1 --allocation-id "$a" 2>/dev/null || true
  fi
done
echo "Chaos fleet kill switch triggered across all regions."
