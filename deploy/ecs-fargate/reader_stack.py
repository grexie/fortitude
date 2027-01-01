"""Render an isolated Fortitude v0.8.7 (Chain 4314 default; 4080 optional) RPC origin stack. Never calls AWS or edits DNS."""
import json
from itertools import combinations


def ref(key):
    return {"Ref": key}


def attr(key, field):
    return {"Fn::GetAtt": [key, field]}


def resource(kind, **props):
    return {"Type": "AWS::" + kind, "Properties": props}


def template():
    params = {p: {"Type": "String", "MinLength": 1} for p in (
        "Cluster TrustedProxyCidrs ExecutionRole ReaderRole Image ArchiveBucket ArchivePrefix Peers Roster "
        "Certificate PrivateZone OriginName IngressGroup ReaderGroup SubnetA SubnetB SubnetC Vpc "
        "FileSystemA FileSystemB FileSystemC AccessPointA AccessPointB AccessPointC").split()}
    for name, typ in {"SubnetC": "Subnet", "SubnetA": "Subnet", "SubnetB": "Subnet", "Vpc": "VPC",
                      "IngressGroup": "SecurityGroup", "ReaderGroup": "SecurityGroup"}.items():
        params[name] = {"Type": "AWS::EC2::" + typ + "::Id"}
    params["Image"]["AllowedPattern"] = r"[^\s@]+@sha256:[0-9a-f]{64}"
    params["ChainId"] = {"Type": "String", "Default": "4314", "AllowedPattern": r"^[0-9]+$"}
    params["SyncAuthTokenSecretArn"] = {
        "Type": "String",
        "MinLength": 1,
        "AllowedPattern": r"^arn:aws:secretsmanager:[^:]+:[0-9]{12}:secret:.+",
    }
    params["RpcApiKeyHashes"] = {"Type": "String", "Default": ""}
    params["RpcApiKeyRps"] = {"Type": "String", "Default": "500", "AllowedPattern": r"^[0-9]+$"}
    params["RpcApiKeyMaxInflight"] = {"Type": "String", "Default": "64", "AllowedPattern": r"^[0-9]+$"}
    params["RpcApiKeyMaxWs"] = {"Type": "String", "Default": "64", "AllowedPattern": r"^[0-9]+$"}
    rules = {}
    for name in ("Subnet", "FileSystem", "AccessPoint"):
        checks = [{"Assert": {"Fn::Not": [{"Fn::Equals": [ref(name + a), ref(name + b)]}]},
                   "AssertDescription": f"Use distinct {name} IDs for {a} and {b}"}
                  for a, b in combinations("ABC", 2)]
        rules[name + "Isolation"] = {"Assertions": checks}
    resources = {"Logs": resource("Logs::LogGroup", RetentionInDays=14)}
    lb = "Origin"
    resources[lb] = resource("ElasticLoadBalancingV2::LoadBalancer",
                             Scheme="internal", Type="application",
                             LoadBalancerAttributes=[dict(Key="idle_timeout.timeout_seconds", Value="180"),
                                                     dict(Key="routing.http.xff_header_processing.mode", Value="append"),
                                                     dict(Key="routing.http.xff_client_port.enabled", Value="false")],
                             SecurityGroups=[ref("IngressGroup")],
                             Subnets=[ref("Subnet" + z) for z in "ABC"])
    # Separate listeners avoid weighted forwarding to an empty target group.
    # ECS tracks target IPs. Each edge checks the three listeners independently.
    for i, zone in enumerate("ABC"):
        tg, listener, task = (prefix + zone for prefix in ("Targets", "Https", "Task"))
        resources[tg] = resource("ElasticLoadBalancingV2::TargetGroup", VpcId=ref("Vpc"),
                                 TargetType="ip", Port=8545, Protocol="HTTP",
                                 TargetGroupAttributes=[dict(Key="deregistration_delay.timeout_seconds", Value="20")],
                                 HealthCheckPath="/readyz", HealthCheckIntervalSeconds=5,
                                 HealthCheckTimeoutSeconds=3, HealthyThresholdCount=2,
                                 UnhealthyThresholdCount=2, Matcher={"HttpCode": "200"})
        resources[listener] = resource("ElasticLoadBalancingV2::Listener",
                                       LoadBalancerArn=ref(lb), Port=8541 + i, Protocol="HTTPS",
                                       SslPolicy="ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
                                       Certificates=[{"CertificateArn": ref("Certificate")}],
                                       DefaultActions=[{"Type": "forward", "TargetGroupArn": ref(tg)}])
        env = {"FORT_IMAGE_DIGEST": {"Fn::Select": [1, {"Fn::Split": ["@", ref("Image")]}]},
               "FORT_TRUSTED_PROXY_CIDRS": ref("TrustedProxyCidrs"),
               "FORT_BOOTSTRAP_PEERS": ref("Peers"), "FORT_TRUSTED_VALIDATORS": ref("Roster"),
               "FORT_GENESIS_FILE": "/etc/fortitude/genesis/maranaia-v0.8.10.json",
               "FORT_ARCHIVE_S3_BUCKET": ref("ArchiveBucket"), "FORT_ARCHIVE_S3_PREFIX": ref("ArchivePrefix"),
               "FORT_RPC_API_KEY_HASHES": ref("RpcApiKeyHashes"),
               "FORT_RPC_API_KEY_RPS": ref("RpcApiKeyRps"),
               "FORT_RPC_API_KEY_MAX_INFLIGHT": ref("RpcApiKeyMaxInflight"),
               "FORT_RPC_API_KEY_MAX_WS": ref("RpcApiKeyMaxWs"),
               "AWS_REGION": ref("AWS::Region")}
        container = dict(Name="reader", Image=ref("Image"), Essential=True, User="65532:65532",
                         ReadonlyRootFilesystem=True,
                         LinuxParameters=dict(Capabilities=dict(Drop=["ALL"])),
                         Command=["node", "--role", "rpc", "--consensus", "bft",
                                  "--genesis-file", "/etc/fortitude/genesis/maranaia-v0.8.10.json",
                                  "--db", "/data/fort.sqlite",
                                  "--chain-id", ref("ChainId"), "--min-quorum", "3", "--require-quorum-readiness",
                                  "--max-inflight", "128", "--max-per-client", "8",
                                  "--rpc-requests-per-second", "40"],
                         Environment=[dict(Name=k, Value=v) for k, v in env.items()]
                                     + [dict(Name="SQLITE_TMPDIR", Value="/data"),
                                        dict(Name="TMPDIR", Value="/data")],
                         Secrets=[dict(Name="FORT_SYNC_AUTH_TOKEN", ValueFrom=ref("SyncAuthTokenSecretArn"))],
                         MountPoints=[dict(ContainerPath="/data", SourceVolume="reader")],
                         PortMappings=[dict(ContainerPort=8545, Protocol="tcp")],
                         HealthCheck=dict(Command=["CMD", "curl", "-fsS", "http://127.0.0.1:8545/healthz"],
                                          Interval=30, Timeout=5, Retries=5, StartPeriod=300),
                         LogConfiguration=dict(LogDriver="awslogs", Options={
                             "awslogs-group": ref("Logs"), "awslogs-region": ref("AWS::Region"),
                             "awslogs-stream-prefix": "reader-" + zone}))
        volume = dict(FilesystemId=ref("FileSystem" + zone), TransitEncryption="ENABLED",
                      AuthorizationConfig=dict(AccessPointId=ref("AccessPoint" + zone), IAM="ENABLED"))
        resources[task] = resource("ECS::TaskDefinition", NetworkMode="awsvpc",
                                   RequiresCompatibilities=["FARGATE"], Cpu="1024", Memory="2048",
                                   RuntimePlatform=dict(CpuArchitecture="ARM64", OperatingSystemFamily="LINUX"),
                                   TaskRoleArn=ref("ReaderRole"), ExecutionRoleArn=ref("ExecutionRole"),
                                   ContainerDefinitions=[container],
                                   Volumes=[dict(Name="reader", EFSVolumeConfiguration=volume)])
        network = dict(AssignPublicIp="DISABLED", SecurityGroups=[ref("ReaderGroup")],
                       Subnets=[ref("Subnet" + zone)])
        service = resource("ECS::Service", Cluster=ref("Cluster"), TaskDefinition=ref(task),
                           LaunchType="FARGATE", DesiredCount=1, HealthCheckGracePeriodSeconds=900,
                           DeploymentConfiguration=dict(MaximumPercent=100, MinimumHealthyPercent=0,
                                                        DeploymentCircuitBreaker=dict(Enable=True, Rollback=True)),
                           LoadBalancers=[dict(ContainerName="reader", ContainerPort=8545, TargetGroupArn=ref(tg))],
                           NetworkConfiguration=dict(AwsvpcConfiguration=network))
        service["DependsOn"] = [listener] + (["Reader" + "ABC"[i-1]] if i else [])
        resources["Reader" + zone] = service
    resources["OriginAddress"] = resource("Route53::RecordSet", HostedZoneId=ref("PrivateZone"),
        Name=ref("OriginName"), Type="A",
        AliasTarget=dict(DNSName=attr(lb, "DNSName"), HostedZoneId=attr(lb, "CanonicalHostedZoneID"),
                         EvaluateTargetHealth=False))
    return {"AWSTemplateFormatVersion": "2010-09-09", "Parameters": params, "Rules": rules,
            "Resources": resources, "Outputs": {"Reader" + z: {"Value": attr("Reader" + z, "Name")}
                                                 for z in "ABC"}}


def origins(external=False):
    """ECS-managed target groups for three EXISTING services. No additional tasks."""
    full = template()
    keep = {"Origin", "OriginAddress"} | {prefix+z for z in "ABC" for prefix in ("Targets", "Https")}
    resources = {k:v for k,v in full["Resources"].items() if k in keep}
    parameters = {k:v for k,v in full["Parameters"].items()
                  if k in "SubnetA SubnetB SubnetC Vpc IngressGroup Certificate PrivateZone OriginName".split()}
    if external:
        # Caller must provision an ingress SG limited to the edge egress addresses.
        resources["Origin"]["Properties"]["Scheme"] = "internet-facing"
        # Cloudflare owns the external zone. Publish the TLS alias separately.
        del parameters["PrivateZone"], parameters["OriginName"], resources["OriginAddress"]
    outputs = {"Targets"+z: {"Value":ref("Targets"+z)} for z in "ABC"}
    outputs["OriginDnsName"] = {"Value":attr("Origin","DNSName")}
    outputs["OriginArn"] = {"Value":ref("Origin")}
    return {"AWSTemplateFormatVersion": "2010-09-09", "Parameters": parameters,
            "Rules": {"SubnetIsolation":full["Rules"]["SubnetIsolation"]}, "Resources":resources,
            "Outputs": outputs}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--existing", choices=["private","restricted-edge"])
    option = parser.parse_args().existing
    print(json.dumps(origins(option=="restricted-edge") if option else template(), indent=2))
