# Chain 4080 placement review

Use the actual ECS service names in producer, attester, attester order.
Run the check before rollout and after every replacement. A successful check
only confirms ECS placement. Require separate target health, fencing and
recovery evidence. No fault injection on the public network.

```sh
python3 placement.py --cluster "$CLUSTER" --signers "$PRIMARY" "$ROOT2" "$ROOT3" --rpc "$RPC1" "$RPC2"
```

To audit a single existing RPC service, omit the second name. This reports a
redundancy failure. To prepare a review-only plan, supply an EC2
describe-subnets JSON file of approved private subnets across three zones
with `--plan-subnets subnets.json`. Preserve security groups, service
discovery, storage mounts and public IP settings. Check each selected zone
for durable storage access and capacity. Match each subnet group to its
service before applying anything. Never start a second producer.

1. Verify the pinned three identities, finalised certificate, roots and
   highest signer watermarks. Preserve Chain 4080 state and the account
   roster. Keep all observation and storage policy changes disabled.
2. Provide two RPC services with separate databases, writer leases and
   health-checked targets in independent zones. Keep the faucet single-writer
   behind separate routing. Do not copy its signing key into a standby.
3. Move one attester at a time. Retire the old task, confirm it cannot sign,
   acquire the next durable fencing token and verify rejoin and quorum before
   touching the next service. Halt on rollback of a token or signed height.
4. In an isolated replica with independent test keys, withdraw each zone
   in turn. Fence a lost producer before starting its replacement. If the
   old signer cannot be fenced, stop. Preserve its identity and signer
   journal. Verify a new two-signature checkpoint with no conflicting vote,
   RPC read and receipt recovery, restoration of the old zone and rejoin.
   Record UTC times, old and new fencing counters, last signed height, first
   finalised height and hash, RPC outage duration and rejoin roots.
5. Require a separate review of the results before deployment. Rollback
   retains the highest signer journal and fencing counters. Never restore
   an earlier writable signer snapshot.

## Interpreting the offline model

The first signer is the only producer. The loss table counts surviving
roles before any replacement. Two surviving attesters alone cannot produce
a new block. Unknown or duplicate task placements contribute no reserve.
The table assumes healthy surviving tasks and independent storage, routing
and service dependencies. The model cannot demonstrate those assumptions.

For an offline plan, pass `--zone-order Z1 Z2 Z3` with the three verified
zones in preferred signer order. The first two RPCs use Z1 and Z2. Prefer
an order that retains the producer and an existing attester in their zones.
All three zones must exist in the approved subnet file. The plan makes
no infrastructure changes.

The live checker counts only stable tasks with explicit ECS health
`HEALTHY` as reserves. Missing checks and `UNKNOWN` require independent
confirmation and fail this screen. A zone-only inventory can be passed
to `zone_loss` for a placement estimate without health verification.
For offline service plans, use each entry’s normalized `role` as the key.
Check shared edge routing and regional storage separately.
