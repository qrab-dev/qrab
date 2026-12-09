#!/usr/bin/env python3
"""Summarize Debian fixes while preserving every scanner match for review."""
import json
from pathlib import Path
import sys


def main(out: Path) -> None:
    images = {}
    fixable = []
    for component in ('manager', 'operator'):
        report = json.loads((out / f'{component}.grype.json').read_text())
        matches = report['matches']
        fixed = []
        other = 0
        guest_kernel = 0
        for match in matches:
            artifact = match['artifact']
            vulnerability = match['vulnerability']
            if artifact['type'] == 'linux-kernel':
                guest_kernel += 1
            if artifact['type'] == 'deb' and vulnerability['fix']['state'] == 'fixed':
                finding = {
                    'component': component,
                    'id': vulnerability['id'],
                    'package': artifact['name'],
                    'installed': artifact['version'],
                    'fix_versions': vulnerability['fix']['versions'],
                    'namespace': vulnerability['namespace'],
                }
                fixed.append(finding)
                fixable.append(finding)
            else:
                other += 1
        images[component] = {
            'reference': (out / f'{component}.ref').read_text().strip(),
            'fixed_debian_count': len(fixed),
            'other_match_count': other,
            'guest_kernel_match_count': guest_kernel,
        }
    (out / 'summary.json').write_text(json.dumps({
        'schema': 1,
        'images': images,
        'fixable_debian': sorted(fixable, key=lambda item: (item['component'], item['package'], item['id'])),
    }, indent=2) + '\n')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
