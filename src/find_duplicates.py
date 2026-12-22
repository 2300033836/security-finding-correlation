
try:
    from src.deduplicate import (
        are_duplicates,
        get_finding_category,
        merge_findings,
        normalize_host,
        normalize_port,
    )
except ModuleNotFoundError:
    from deduplicate import (
        are_duplicates,
        get_finding_category,
        merge_findings,
        normalize_host,
        normalize_port,
    )


def _location_buckets(findings):
    buckets = {}

    for index, finding in enumerate(findings):
        host = normalize_host(finding.get("host"))
        port = normalize_port(finding.get("port"))

        if not host or not port:
            continue

        buckets.setdefault((host, port), []).append((index, finding))

    return buckets


def find_duplicate_pairs(findings):
    duplicate_pairs = []

    for bucket in _location_buckets(findings).values():
        for i in range(len(bucket)):
            for j in range(i + 1, len(bucket)):
                finding1 = bucket[i][1]
                finding2 = bucket[j][1]

                is_duplicate, similarity = are_duplicates(
                    finding1,
                    finding2
                )

                if not is_duplicate:
                    continue

                host1 = finding1.get("host")
                host2 = finding2.get("host")
                port1 = finding1.get("port")
                port2 = finding2.get("port")
                category1 = get_finding_category(finding1)
                category2 = get_finding_category(finding2)

                duplicate_pairs.append({
                    "finding1": finding1["finding_id"],
                    "finding2": finding2["finding_id"],
                    "finding1_title": finding1.get("title", ""),
                    "finding2_title": finding2.get("title", ""),
                    "finding1_tool": finding1.get("source_tool", ""),
                    "finding2_tool": finding2.get("source_tool", ""),
                    "finding1_severity": finding1.get("severity", "unknown"),
                    "finding2_severity": finding2.get("severity", "unknown"),
                    "similarity": similarity,
                    "host_match": bool(
                        host1 and host2 and
                        normalize_host(host1) == normalize_host(host2)
                    ),
                    "port_match": bool(
                        port1 is not None and
                        port2 is not None and
                        normalize_port(port1) == normalize_port(port2)
                    ),
                    "host": host1,
                    "port": port1,
                    "evidence": (
                        f"Same finding category: {category1}"
                        if category1 and category1 == category2
                        else "Semantic title and description similarity"
                    ),
                    "review_status": "pending"
                })

    return duplicate_pairs


def merge_duplicate_findings(findings, duplicate_pairs=None):
    if duplicate_pairs is None:
        duplicate_pairs = find_duplicate_pairs(findings)

    duplicate_ids = {
        frozenset((pair["finding1"], pair["finding2"]))
        for pair in duplicate_pairs
    }
    merged_findings = []
    used_findings = set()
    buckets = _location_buckets(findings)
    findings_by_location = {
        finding["finding_id"]: bucket
        for bucket in buckets.values()
        for _, finding in bucket
    }

    for index, finding in enumerate(findings):
        if finding["finding_id"] in used_findings:
            continue

        current_finding = finding
        bucket = findings_by_location.get(finding["finding_id"], [])

        for candidate_index, candidate in bucket:
            if candidate is finding:
                continue

            if candidate_index <= index:
                continue
            if candidate["finding_id"] in used_findings:
                continue

            pair_key = frozenset((
                current_finding["finding_id"],
                candidate["finding_id"]
            ))

            if pair_key in duplicate_ids:
                current_finding = merge_findings(
                    current_finding,
                    candidate
                )

                used_findings.add(candidate["finding_id"])

        merged_findings.append(current_finding)

    return merged_findings
