"""Scan one Terraform file for SSH/RDP access, public RDS and broad IAM grants."""
import argparse
import ipaddress
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import hcl2
from lark import Tree

TREE_PATH = Path(__file__).with_name("trees.json")


# IAM policy parsing
@dataclass
class Unknown:
    expression: str


def literal(raw):
    if isinstance(raw, dict):
        return {json.loads(k) if k.startswith('"') else k: literal(v) for k, v in raw.items()}
    if isinstance(raw, list):
        return [literal(v) for v in raw]
    if isinstance(raw, str):
        if raw.startswith('"') and raw.endswith('"'):
            try:
                decoded = json.loads(raw)
            except ValueError:
                return Unknown(raw)
            return Unknown(raw) if '${' in decoded or '%{' in decoded else decoded
        return Unknown(raw)
    return raw


def field(raw):
    if isinstance(raw, Unknown):
        return {'status': 'unknown', 'expression': raw.expression}
    if isinstance(raw, list):
        return {'status': 'list', 'items': [field(x) for x in raw]}
    if raw is None:
        return {'status': 'unknown', 'reason': 'missing_or_null'}
    return {'status': 'known', 'value': raw}


def policy_statements(raw):
    try:
        if raw is None:
            raise ValueError('Policy is missing.')
        if not isinstance(raw, str):
            raise ValueError('Policy must be a JSON string or a supported jsonencode expression.')
        match = re.fullmatch(r'\$\{jsonencode\((.*)\)\}', raw, re.S)
        if match:
            data = literal(hcl2.loads('payload = ' + match[1])['payload'])
        else:
            # The installed parser preserves heredoc delimiters inside outer quotes.
            heredoc = re.fullmatch(r'"<<-?(\w+)\n(.*)\n\s*\1"', raw, re.S)
            if heredoc:
                text = heredoc[2]
            else:
                decoded = literal(raw)
                if isinstance(decoded, Unknown):
                    return [{'permission_id': 'policy', 'policy_status': 'unknown'}]
                text = decoded
            if '${' in text or '%{' in text:
                return [{'permission_id': 'policy', 'policy_status': 'unknown'}]
            data = json.loads(text)
        if isinstance(data, Unknown):
            return [{'permission_id': 'policy', 'policy_status': 'unknown'}]
        if not isinstance(data, dict) or 'Statement' not in data:
            raise ValueError('Policy must contain Statement.')
        statements = data['Statement']
        if isinstance(statements, Unknown):
            return [{'permission_id': 'policy', 'policy_status': 'unknown'}]
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            raise ValueError('Statement must be an object or list.')
        records = []
        for index, statement in enumerate(statements):
            record = {'permission_id': f'Statement[{index}]', 'policy_status': 'known'}
            if isinstance(statement, Unknown):
                record['policy_status'] = 'unknown'
            elif not isinstance(statement, dict):
                record.update(policy_status='invalid', error='Statement must be an object.')
            else:
                record.update(effect=field(statement.get('Effect')), action=field(statement.get('Action')),
                              resource=field(statement.get('Resource')), has_condition=bool(statement.get('Condition')),
                              unsupported_negation='NotAction' in statement or 'NotResource' in statement)
            records.append(record)
        return records
    except (ValueError, TypeError, KeyError) as exc:
        return [{'permission_id': 'policy', 'policy_status': 'invalid', 'error': str(exc)}]


# Terraform parsing
GROUPS = {"aws_security_group", "aws_default_security_group"}
STANDALONE = {"aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}
SOURCE_FIELDS = {
    "cidr_ipv4": "ipv4_cidr", "cidr_blocks": "ipv4_cidr",
    "cidr_ipv6": "ipv6_cidr", "ipv6_cidr_blocks": "ipv6_cidr",
    "referenced_security_group_id": "security_group_reference",
    "source_security_group_id": "security_group_reference",
    "security_groups": "security_group_reference",
    "prefix_list_id": "prefix_list_reference", "prefix_list_ids": "prefix_list_reference",
}


def value(raw):
    """Preserve expression strings; never evaluate them as Python or Terraform."""
    if raw is None:
        return {"status": "unknown", "reason": "missing"}
    if isinstance(raw, (int, float, bool)):
        return {"status": "known", "value": raw}
    if isinstance(raw, str) and raw.startswith('"') and raw.endswith('"'):
        try:
            literal = json.loads(raw)
        except ValueError:
            pass
        else:
            # Conservative: escaped interpolation is also unknown in this probe.
            if "${" not in literal and "%{" not in literal:
                return {"status": "known", "value": literal}
    return {"status": "unknown", "expression": raw}


def protocol(raw):
    item = value(raw)
    if item["status"] == "known":
        item["original"] = item["value"]
        item["value"] = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "-1": "all"}.get(str(item["value"]), str(item["value"]))
    return item


def group_target(raw):
    item = value(raw)
    if item['status'] == 'known' and isinstance(item['value'], str) and re.fullmatch(r'sg-(?:[0-9a-f]{8}|[0-9a-f]{17})', item['value']):
        return {'kind': 'literal', 'id': item['value']}
    expression = raw
    if isinstance(raw, str) and raw.startswith('"'):
        try:
            expression = json.loads(raw)
        except ValueError:
            pass
    match = re.fullmatch(r'\$\{((?:aws_security_group|aws_default_security_group)\.[\w-]+)\.id\}', expression or '') if isinstance(expression, str) else None
    if match:
        return {'kind': 'resource', 'id': match[1]}
    return {'kind': 'unknown', 'value': item}


def block_name(block):
    return str(block.children[0].children[0])


def direct_blocks(block):
    body = next(c for c in block.children if isinstance(c, Tree) and c.data == "body")
    return [c for c in body.children if isinstance(c, Tree) and c.data == "block"]


def parse_text(text):
    result = {"permissions": [], "groups": [], "resources": [], "statements": []}
    try:
        syntax = hcl2.parses_to_tree(text)
        # Keep quoted literal strings distinct from expression serialization.
        parsed = hcl2.loads(text)
    except Exception as exc:
        raise ValueError("Unable to parse Terraform file.") from exc
    resources = [b for b in syntax.children[0].children if isinstance(b, Tree) and b.data == "block" and block_name(b) == "resource"]
    for entry, node in zip(parsed.get("resource", []), resources, strict=True):
        raw_type, named = next(iter(entry.items()))
        kind = json.loads(raw_type)
        raw_name, attrs = next(iter(named.items()))
        address = kind + "." + json.loads(raw_name)
        if kind not in GROUPS | STANDALONE | {'aws_db_instance', 'aws_iam_policy'}:
            continue
        count = attrs.get('count', 1)
        each = attrs.get('for_each', None)
        if count == 0 or each in ({}, []):
            continue
        conditional = type(count) is not int or ('for_each' in attrs and not isinstance(each, (dict, list)))
        context = {'resource_address': address, 'conditional': conditional, 'line': node.meta.line}
        if kind == 'aws_db_instance':
            result['resources'].append({**context, 'publicly_accessible': value(attrs.get('publicly_accessible'))})
            continue
        if kind == 'aws_iam_policy':
            result['statements'].extend({**context, **statement} for statement in policy_statements(attrs.get('policy')))
            continue
        cloud_scope = {'provider': attrs.get('provider', 'aws'),
                       'region': value(attrs['region']) if 'region' in attrs else {'status': 'known', 'value': 'provider-default'}}
        if kind in GROUPS:
            result['groups'].append({**context, 'cloud_scope': cloud_scope})
            blocks = [b for b in direct_blocks(node) if block_name(b) == "ingress"]
            entries = attrs.get("ingress", [])
            if not isinstance(entries, list) or len(entries) != len(blocks):
                continue
            candidates = zip(entries, blocks, strict=True)
        else:
            candidates = [(attrs, node)]
        for fields, location in candidates:
            sources = []
            for field, source_type in SOURCE_FIELDS.items():
                if field not in fields:
                    continue
                raw = fields[field]
                for element in raw if isinstance(raw, list) else [raw]:
                    item = value(element)
                    # Group membership is the restriction even when its ID is symbolic.
                    sources.append({"type": source_type, "attribute": field, **item})
            if "self" in fields and fields["self"] is not False:
                sources.append({"type": "self_reference", "attribute": "self", **value(fields["self"])})
            direction = value(fields.get("type")) if kind == "aws_security_group_rule" else {"status": "known", "value": "ingress"}
            result["permissions"].append({
                **context, "line": location.meta.line,
                "cloud_scope": cloud_scope,
                "target_group": {'kind': 'resource', 'id': address} if kind in GROUPS else group_target(attrs.get('security_group_id')),
                "direction": direction, "protocol": protocol(fields.get("ip_protocol", fields.get("protocol"))),
                "ports": {"from": value(fields.get("from_port")), "to": value(fields.get("to_port"))},
                "sources": sources,
            })
    return result


# Detection conditions
class AssessmentError(ValueError):
    """Invalid configuration: cannot safely evaluate this permission."""


def is_ingress(permission, policy):
    item = permission['direction']
    if item['status'] != 'known':
        return 'unknown'
    if item['value'] not in ('ingress', 'egress'):
        raise AssessmentError('Invalid rule direction.')
    return str(item['value'] == 'ingress').lower()


def includes_transport(permission, policy):
    item = permission['protocol']
    if item['status'] != 'known':
        return 'unknown'
    name = item['value']
    original = str(item.get('original', name))
    if name == 'all' and original != '-1' and not permission['resource_address'].startswith('aws_security_group_rule.'):
        raise AssessmentError('The all alias is supported only on legacy standalone rules; other forms require -1.')
    if name not in ('tcp', 'udp', 'icmp', 'icmpv6', 'all'):
        if not re.fullmatch(r'\d+', str(name)) or not 0 <= int(name) <= 255:
            raise AssessmentError('Invalid protocol name or number.')
    target = policy.get('transport', 'tcp')
    return str(name in (target, 'all')).lower()


def includes_port(permission, policy):
    target = policy.get('port', 22)
    if permission['protocol'].get('value') == 'all':
        return 'true'
    bounds = permission['ports']
    for item in bounds.values():
        if item['status'] == 'known' and (type(item['value']) is not int or not 0 <= item['value'] <= 65535):
            raise AssessmentError('Port bounds must be integers between 0 and 65535.')
    if any(item['status'] != 'known' for item in bounds.values()):
        return 'unknown'
    low, high = bounds['from']['value'], bounds['to']['value']
    if low > high:
        raise AssessmentError('Port range starts after it ends.')
    return str(low <= target <= high).lower()


def public_rds(resource, policy):
    item = resource['publicly_accessible']
    if item['status'] != 'known':
        return 'unknown'
    if type(item['value']) is not bool:
        raise AssessmentError('publicly_accessible must be a boolean.')
    return str(item['value']).lower()


def wildcard(item):
    if item['status'] == 'unknown':
        return None
    if item['status'] == 'list':
        results = [wildcard(x) for x in item['items']]
        return True if True in results else None if None in results else False
    if not isinstance(item.get('value'), str):
        raise AssessmentError('IAM Action/Resource must be strings or lists of strings.')
    return item['value'] == '*'


def broad_iam(statement, policy):
    status = statement['policy_status']
    if status == 'invalid':
        raise AssessmentError(statement['error'])
    if status == 'unknown':
        return 'unknown'
    effect = statement['effect']
    if effect['status'] == 'known' and effect.get('value') == 'Deny':
        return 'clean'
    if effect['status'] == 'known' and effect.get('value') != 'Allow':
        raise AssessmentError('IAM Effect must be Allow or Deny.')
    if statement['unsupported_negation']:
        return 'unknown'
    actions, resources = wildcard(statement['action']), wildcard(statement['resource'])
    if actions is False or resources is False:
        return 'clean'
    if actions is None or resources is None or effect['status'] != 'known':
        return 'unknown'
    return 'conditional' if statement['has_condition'] else 'broad'


def classify_sources(permission, policy):
    sources = permission['sources']
    networks = {4: [], 6: []}
    unresolved = not sources
    for item in sources:
        kind = item['type']
        if kind == 'security_group_reference':
            if item.get('reason') == 'missing' or (item['status'] == 'known' and not isinstance(item['value'], str)):
                raise AssessmentError('Invalid security-group source.')
            # A symbolic group ID still restricts the source to group membership.
            continue
        if kind == 'self_reference':
            if item['status'] == 'known' and item['value'] is True:
                continue
            if item['status'] == 'known':
                raise AssessmentError('Self reference must be a boolean.')
        if kind == 'prefix_list_reference' or item['status'] != 'known':
            unresolved = True
            continue
        if kind not in ('ipv4_cidr', 'ipv6_cidr'):
            raise AssessmentError('Unsupported source type.')
        try:
            if not isinstance(item['value'], str) or '/' not in item['value']:
                raise ValueError('Expected a CIDR string.')
            net = ipaddress.ip_network(item['value'], strict=False)
            if net.version != (4 if kind == 'ipv4_cidr' else 6):
                raise ValueError('CIDR address family does not match attribute.')
        except ValueError as exc:
            raise AssessmentError(f'Invalid source network: {exc}') from exc
        networks[net.version].append(net)
    broad = False
    for family, nets in networks.items():
        size = 1 << (32 if family == 4 else 128)
        covered = sum(net.num_addresses for net in ipaddress.collapse_addresses(nets))
        if covered == size:
            return 'unrestricted'
        if covered * 100 >= size * policy['broad_percent']:
            broad = True
    if broad:
        return 'broad'
    return 'unknown' if unresolved else 'restricted'


EVALUATORS = {
    'public_rds': (public_rds, {'true', 'false', 'unknown'}),
    'broad_iam': (broad_iam, {'broad', 'conditional', 'clean', 'unknown'}),
    'includes_transport': (includes_transport, {'true', 'false', 'unknown'}),
    'includes_port': (includes_port, {'true', 'false', 'unknown'}),
    'classify_sources': (classify_sources, {'unrestricted', 'broad', 'restricted', 'unknown'}),
    'is_ingress': (is_ingress, {'true', 'false', 'unknown'}),
}


# Decision tree interpreter
class TreeError(ValueError):
    pass


class DecisionEngine:
    def __init__(self, tree):
        self.tree = tree
        self.validate()

    def validate(self):
        tree = self.tree
        if tree.get('schema_version') != 'prototype-1' or tree.get('scope') != 'current_permission':
            raise TreeError('Unsupported tree version or scope.')
        nodes = tree.get('nodes', {})
        policy = tree.get('policy', {})
        if tree.get('input') == 'normalized_security_group_permission':
            threshold = policy.get('broad_percent')
            if type(threshold) is not int or not 1 <= threshold <= 100:
                raise TreeError('Invalid broad access percentage.')
        if 'transport' in policy and policy['transport'] not in ('tcp', 'udp'):
            raise TreeError('Unsupported transport.')
        if 'port' in policy and (type(policy['port']) is not int or not 0 <= policy['port'] <= 65535):
            raise TreeError('Invalid target port.')
        visited = set()

        def walk(name, active, findings):
            if name not in nodes or name in active:
                raise TreeError(f'Missing node or cycle: {name}')
            visited.add(name)
            node = nodes[name]
            findings = dict(findings)
            modes = sum(bool(node.get(k)) for k in ('evaluate', 'actions', 'terminal'))
            if modes != 1:
                raise TreeError(f'Node must have one mode: {name}')
            if node.get('terminal'):
                if 'next' in node or 'branches' in node or any(findings.values()):
                    raise TreeError(f'Invalid terminal or unresolved provisional finding: {name}')
                return
            if 'evaluate' in node:
                if node['evaluate'] not in EVALUATORS:
                    raise TreeError(f'Unknown evaluator: {node["evaluate"]}')
                if set(node.get('branches', {})) != EVALUATORS[node['evaluate']][1] or 'next' in node:
                    raise TreeError(f'Incomplete evaluator branches: {name}')
                targets = node['branches'].values()
            else:
                if 'branches' in node or 'next' not in node:
                    raise TreeError(f'Invalid action continuation: {name}')
                for action in node['actions']:
                    if len(action) != 1:
                        raise TreeError('Actions require one operation.')
                    op, payload = next(iter(action.items()))
                    if op in ('replace', 'clear'):
                        target = payload.get('target')
                        if target not in findings:
                            raise TreeError(f'Action target not present on this path: {target}')
                        del findings[target]
                    if op in ('create', 'replace'):
                        definition = payload if op == 'create' else payload['with']
                        identifier = definition.get('id')
                        if not identifier or identifier in findings or definition.get('classification') not in ('concern', 'possible_concern'):
                            raise TreeError('Invalid or duplicate finding definition.')
                        if not definition.get('provisional') and not definition.get('reason'):
                            raise TreeError('Final findings require reason codes.')
                        findings[identifier] = bool(definition.get('provisional'))
                    elif op != 'clear':
                        raise TreeError(f'Unknown action: {op}')
                targets = [node['next']]
            for target in targets:
                walk(target, active | {name}, findings)

        walk(tree.get('entry'), set(), {})
        if visited != set(nodes):
            raise TreeError('Tree contains unreachable nodes.')

    def evaluate(self, permission):
        findings = {}
        node = self.tree['nodes'][self.tree['entry']]
        while not node.get('terminal'):
            if 'evaluate' in node:
                check = EVALUATORS[node['evaluate']][0]
                outcome = check(permission, self.tree['policy'])
                target = node['branches'][outcome]
            else:
                for action in node['actions']:
                    op, payload = next(iter(action.items()))
                    if op in ('replace', 'clear'):
                        del findings[payload['target']]
                    if op in ('create', 'replace'):
                        flag = payload if op == 'create' else payload['with']
                        findings[flag['id']] = flag
                target = node['next']
            node = self.tree['nodes'][target]
        return [('possible_concern' if permission['conditional'] else flag['classification'],
                 flag['reason']) for flag in findings.values()]


def aggregate_access(records, groups, policy, tree):
    """Combine only matching inbound rules with a known group and address family."""
    engine = DecisionEngine({**tree, 'policy': policy})
    buckets = defaultdict(dict)
    for index, rule in records.items():
        if rule['conditional'] or any(check(rule, policy) != 'true'
                                      for check in (is_ingress, includes_transport, includes_port)):
            continue
        target, scope = rule['target_group'], rule['cloud_scope']
        if target['kind'] == 'unknown' or scope['region']['status'] != 'known':
            continue
        if target['kind'] == 'resource':
            matches = [g for g in groups if g['resource_address'] == target['id']]
            if len(matches) != 1 or matches[0]['conditional'] or matches[0]['cloud_scope'] != scope:
                continue
        for source in rule['sources']:
            if source['type'] in ('ipv4_cidr', 'ipv6_cidr') and source['status'] == 'known':
                key = (target['id'], json.dumps(scope, sort_keys=True), source['type'])
                buckets[key].setdefault(index, []).append(source)

    for members in buckets.values():
        if len(members) < 2:
            continue
        # A single rule already covering the whole family gets its own flag.
        if any(classify_sources({'sources': sources}, policy) == 'unrestricted'
               for sources in members.values()):
            continue
        combined = [s for sources in members.values() for s in sources]
        for flag in engine.evaluate({'sources': combined, 'conditional': False}):
            # Omit rules whose ranges add nothing to the combined coverage.
            needed = dict(members)
            for index in reversed(members):
                remaining = [s for i, sources in needed.items() if i != index for s in sources]
                if classify_sources({'sources': remaining}, policy) == 'unrestricted':
                    del needed[index]
            yield tuple(needed), flag


def scan_file(path):
    if not path.is_file() or path.suffix != '.tf':
        raise ValueError('Provide one existing .tf file.')
    trees = json.loads(TREE_PATH.read_text())
    parsed = parse_text(path.read_text())
    categories = {'normalized_security_group_permission': parsed['permissions'],
                  'rds_instance': parsed['resources'], 'iam_statement': parsed['statements']}
    findings = {}
    errors = set()
    for name, tree in trees.items():
        if name.endswith('-aggregation'):
            continue
        engine = DecisionEngine(tree)
        category = tree['input']
        records = dict(enumerate(categories[category]))
        flags = []
        for index, record in list(records.items()):
            try:
                for level, reason in engine.evaluate(record):
                    flags.append(((index,), level, reason))
            except AssessmentError:
                errors.add(record['line'])
                del records[index]

        aggregate = trees.get(name.removesuffix('-access') + '-aggregation')
        if aggregate:
            for indices, (level, reason) in aggregate_access(records, parsed['groups'], tree['policy'], aggregate):
                # Supersede weaker findings only for this transport and these rules.
                flags = [f for f in flags if not (f[1] == 'possible_concern' and f[0][0] in indices)]
                flags.append((indices, level, reason))

        for indices, level, reason in flags:
            # Merge TCP and UDP only when both refer to the very same RDP rules.
            common = re.sub(r'RDP_(TCP|UDP)', 'RDP', reason)
            key = (category, indices, level, common)
            lines = tuple(sorted({records[i]['line'] for i in indices}))
            if key in findings and findings[key][2] != reason:
                reason = common
            findings[key] = (lines, level, reason)
    return sorted(dict.fromkeys(findings.values()), key=lambda f: f[0]), sorted(errors)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('input', type=Path)
    args = cli.parse_args()
    try:
        findings, errors = scan_file(args.input)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f'ERROR: {exc}')
    for lines, level, reason in findings:
        label = 'Line' if len(lines) == 1 else 'Lines'
        print(f"{level.upper().replace('_', ' ')}: {reason} ({label} {', '.join(map(str, lines))})")
    if errors:
        label = 'line' if len(errors) == 1 else 'lines'
        sys.exit(f"ERROR: Unable to evaluate {label} {', '.join(map(str, errors))}.")
    if not findings:
        print('No flags.')


if __name__ == '__main__':
    main()
