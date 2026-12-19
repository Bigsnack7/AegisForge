from sentinelforge.models import Finding


def _items(client, operation: str, result_key: str) -> list[dict]:
    return [
        item
        for page in client.get_paginator(operation).paginate()
        for item in page.get(result_key, [])
    ]


def scan_vpc(client, region: str) -> list[Finding]:
    findings: list[Finding] = []
    vpcs = _items(client, "describe_vpcs", "Vpcs")
    if not vpcs:
        return findings

    flow_logs = _items(client, "describe_flow_logs", "FlowLogs")
    active_flow_log_vpcs = {
        flow_log.get("ResourceId")
        for flow_log in flow_logs
        if flow_log.get("FlowLogStatus") == "ACTIVE"
        and flow_log.get("DeliverLogsStatus") != "FAILED"
    }
    for vpc in vpcs:
        vpc_id = vpc["VpcId"]
        if vpc_id not in active_flow_log_vpcs:
            findings.append(
                Finding(
                    check_id="vpc-flow-logs-disabled",
                    service="vpc",
                    resource_id=vpc_id,
                    severity="MEDIUM",
                    title="VPC flow logs are not actively delivering",
                    description=(
                        "No flow log for this VPC is ACTIVE without a reported delivery failure."
                    ),
                    remediation=(
                        "Configure VPC Flow Logs to an approved destination and verify delivery."
                    ),
                    evidence={
                        "vpc_id": vpc_id,
                        "flow_logs": [
                            {
                                "flow_log_id": flow_log.get("FlowLogId"),
                                "status": flow_log.get("FlowLogStatus"),
                                "delivery_status": flow_log.get("DeliverLogsStatus"),
                            }
                            for flow_log in flow_logs
                            if flow_log.get("ResourceId") == vpc_id
                        ],
                    },
                    business_impact=(
                        "Limited network telemetry can delay investigation of unexpected "
                        "connections, lateral movement, or data exfiltration."
                    ),
                )
            )

    subnets = _items(client, "describe_subnets", "Subnets")
    route_tables = _items(client, "describe_route_tables", "RouteTables")
    main_route_tables = {
        association.get("RouteTableId")
        for table in route_tables
        for association in table.get("Associations", [])
        if association.get("Main")
    }
    for subnet in subnets:
        subnet_id = subnet["SubnetId"]
        vpc_id = subnet["VpcId"]
        explicitly_associated_tables = [
            table
            for table in route_tables
            if table.get("VpcId") == vpc_id
            and any(
                association.get("SubnetId") == subnet_id
                for association in table.get("Associations", [])
            )
        ]
        associated_tables = explicitly_associated_tables or [
            table
            for table in route_tables
            if table.get("VpcId") == vpc_id and table.get("RouteTableId") in main_route_tables
        ]
        public_routes = [
            route
            for table in associated_tables
            for route in table.get("Routes", [])
            if (
                route.get("DestinationCidrBlock") == "0.0.0.0/0"
                or route.get("DestinationIpv6CidrBlock") == "::/0"
            )
            and route.get("GatewayId", "").startswith("igw-")
            and route.get("State") != "blackhole"
        ]
        public_addressing = (
            subnet.get("MapPublicIpOnLaunch", False)
            or subnet.get("AssignIpv6AddressOnCreation", False)
        )
        if not public_routes or not public_addressing:
            continue
        findings.append(
            Finding(
                check_id="vpc-public-subnet",
                service="vpc",
                resource_id=subnet_id,
                severity="MEDIUM",
                title="Subnet automatically assigns public IP addresses with an internet route",
                description=(
                    "The subnet automatically assigns public IPv4 or IPv6 addresses and its "
                    "effective route table has a default route to an internet gateway."
                ),
                remediation=(
                    "Confirm the subnet is intended to host internet-facing resources; "
                    "otherwise disable automatic public IP assignment and route through controlled "
                    "egress."
                ),
                evidence={
                    "vpc_id": vpc_id,
                    "availability_zone": subnet.get("AvailabilityZone"),
                    "map_public_ip_on_launch": subnet.get("MapPublicIpOnLaunch"),
                    "assign_ipv6_address_on_creation": subnet.get(
                        "AssignIpv6AddressOnCreation"
                    ),
                    "internet_routes": [
                        {
                            "destination": route.get("DestinationCidrBlock"),
                            "destination_ipv6": route.get("DestinationIpv6CidrBlock"),
                            "gateway_id": route.get("GatewayId"),
                            "state": route.get("State"),
                        }
                        for route in public_routes
                    ],
                    "region": region,
                },
                business_impact=(
                    "Workloads launched here may become directly reachable from the internet, "
                    "increasing compromise and service-disruption risk."
                ),
            )
        )
    return findings
