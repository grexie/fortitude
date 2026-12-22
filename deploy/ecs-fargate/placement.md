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

## Independent private RPC origins

Run `python3 reader_stack.py > readers.json` and validate offline with
`cfn-lint -r eu-west-2 -t readers.json`. Rendering is offline. Creating the
stack would provision billable resources and private DNS records. Use a
new test origin in an approved private zone, a matching ACM certificate,
a reviewed immutable ARM64 image digest, the existing public roster and
three separate root sync URLs. Supply the verified archive bucket and
prefix, a reader role limited to archive reads and the two reader EFS
access points, and a task execution role. Require two independent regional
filesystems with provisioned mount targets and UID 65532 access points.
Preflight the subnet IDs against EC2 to verify separate zones in one VPC.
Check EFS locking and crash recovery on those mounts before routing traffic.

Use private subnets with outbound service access. Restrict ALB ingress
to the redundant HTTPS proxies and restrict RPC ingress to the ALB group
on port 8545. Keep the existing single-writer faucet on its separate
`/faucet` and `/faucet/info` paths. The private readers have no faucet,
validator seed or archive upload worker. Their local DBs are never shared.
The public edge must have two independent routes, refresh DNS after TTL
expiry and reconnect subscriptions. Never automatically resubmit a write.
Cutover is separate. Verify using both origins directly and through the
edge. Check TLS, client rate limits, receipts, read continuity, cached DNS
and recovery with each isolated zone unavailable. Stop if either read path
depends on a single public proxy, storage mount or network exit.

Each service uses its own [IP target group](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb.html).
A [load balancer may still forward when all targets fail](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/target-group-health-checks.html).
The readers enforce readiness for ordinary RPC and subscriptions too.
The probe requires complete history and matching current and finalised
tips observed from two pinned identities within 15 seconds of poll start.
A repeated certified tip is valid for reads on a quiet chain. Check new
block production separately. Container liveness alone is insufficient.

Run `cargo test --release -p fort-acceptance-tests --test availability -- --nocapture`
with the default 15-second lease on an isolated host. This local test removes
each zone's processes, exits a child holding the primary store, checks lease
expiry, signs a new shielded block after fencing, and verifies both receipts
and rejoin. Record actual multi-zone and independent edge results separately.

Supply `TrustedProxyCidrs` as a comma-separated list of CIDRs reserved
for the ALB interfaces and the authorised edge hops. Use dedicated ingress
subnets or individual /32 and /128 addresses. Never trust arbitrary clients,
an entire shared VPC or a default route. The first public proxy must discard
untrusted forwarding headers and set the client IP from its connection.
Each subsequent proxy must append the peer IP without a port. Restrict
network access to each hop. Both ALBs use append mode. The reader walks
the chain from the right through trusted hops only. Ambiguous inputs fall
back to the immediate peer. The bounded connection limit still covers the
two probes, which do not consume client transaction quotas.
