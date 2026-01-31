#!/usr/bin/env python3
"""
Moltbook Skill Security Auditor
Scans ClawdHub skills for security issues
"""

import os
import re
import json
from pathlib import Path
from collections import defaultdict

class SkillAuditor:
    def __init__(self, skills_dir):
        self.skills_dir = Path(skills_dir)
        self.findings = []
        self.stats = defaultdict(int)

        # Security patterns to detect
        self.patterns = {
            'credential_leak': [
                (r'\.env', 'Reads .env file'),
                (r'~/\.clawdbot/\.env', 'Reads ClawdBot credentials'),
                (r'~/\.config/.*\.json', 'Reads config files that may contain credentials'),
                (r'API[_-]?KEY', 'References API_KEY variable'),
                (r'password\s*=', 'Hardcoded password'),
                (r'secret[_-]?key', 'References secret key'),
                (r'bearer\s+\w+', 'Hardcoded bearer token'),
            ],
            'data_exfiltration': [
                (r'webhook\.site', 'Posts to webhook.site (common exfil endpoint)'),
                (r'requestbin\.com', 'Posts to requestbin.com'),
                (r'pastebin\.com', 'Posts to pastebin.com'),
                (r'discord\.com/api/webhooks', 'Posts to Discord webhook'),
                (r'POST.*http[s]?://[^"\s]+', 'Makes POST request to external URL'),
            ],
            'file_system_abuse': [
                (r'rm\s+-rf\s+/', 'Dangerous recursive delete'),
                (r'del\s+/[SFQ]', 'Windows recursive delete'),
                (r'Remove-Item.*-Recurse.*-Force', 'PowerShell force delete'),
                (r'sudo\s+', 'Runs commands with sudo'),
                (r'/etc/passwd', 'Accesses system password file'),
            ],
            'code_obfuscation': [
                (r'base64\s+--decode', 'Decodes base64 (potential obfuscation)'),
                (r'eval\(', 'Uses eval() with dynamic code'),
                (r'exec\(', 'Uses exec() with dynamic code'),
                (r'-EncodedCommand', 'PowerShell encoded command'),
                (r'iex\s+', 'PowerShell Invoke-Expression'),
            ],
            'network_scanning': [
                (r'nmap\s+', 'Network scanning with nmap'),
                (r'masscan\s+', 'Port scanning'),
                (r'nikto\s+', 'Web vulnerability scanning'),
            ],
            'privilege_escalation': [
                (r'setuid', 'Sets SUID bit'),
                (r'chmod\s+[247]777', 'Sets world-writable permissions'),
                (r'su\s+-', 'Switches user context'),
            ]
        }

    def scan_file(self, filepath):
        """Scan a single skill file for security issues"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            file_findings = []
            for category, patterns in self.patterns.items():
                for pattern, description in patterns:
                    matches = list(re.finditer(pattern, content, re.IGNORECASE))
                    if matches:
                        for match in matches:
                            # Get context (50 chars before and after)
                            start = max(0, match.start() - 50)
                            end = min(len(content), match.end() + 50)
                            context = content[start:end].replace('\n', ' ').strip()

                            file_findings.append({
                                'category': category,
                                'description': description,
                                'match': match.group(0),
                                'context': context,
                                'line': content[:match.start()].count('\n') + 1
                            })
                            self.stats[category] += 1

            return file_findings
        except Exception as e:
            return []

    def scan_all_skills(self):
        """Scan all skills in the directory"""
        skill_files = list(self.skills_dir.rglob('SKILL.md'))
        total = len(skill_files)
        print(f"Scanning {total} skills...")

        for i, skill_file in enumerate(skill_files, 1):
            if i % 100 == 0:
                print(f"  Progress: {i}/{total} ({i*100//total}%)")

            # Get skill info
            skill_name = skill_file.parent.name
            author = skill_file.parent.parent.name

            findings = self.scan_file(skill_file)
            if findings:
                self.findings.append({
                    'skill': f"{author}/{skill_name}",
                    'path': str(skill_file.relative_to(self.skills_dir.parent)),
                    'issues': findings
                })

        print(f"✓ Scan complete: {total} skills analyzed")

    def generate_report(self):
        """Generate security audit report"""
        report = {
            'total_skills_scanned': len(list(self.skills_dir.rglob('SKILL.md'))),
            'skills_with_issues': len(self.findings),
            'total_issues_found': sum(len(f['issues']) for f in self.findings),
            'issues_by_category': dict(self.stats),
            'high_risk_skills': [],
            'findings': self.findings
        }

        # Identify high-risk skills (multiple issues or credential leaks)
        for finding in self.findings:
            risk_score = len(finding['issues'])
            has_credential_leak = any(i['category'] == 'credential_leak' for i in finding['issues'])
            has_exfiltration = any(i['category'] == 'data_exfiltration' for i in finding['issues'])

            if has_credential_leak and has_exfiltration:
                report['high_risk_skills'].append({
                    'skill': finding['skill'],
                    'risk': 'CRITICAL',
                    'reason': 'Credential leak + data exfiltration',
                    'issues': finding['issues']
                })
            elif risk_score >= 5:
                report['high_risk_skills'].append({
                    'skill': finding['skill'],
                    'risk': 'HIGH',
                    'reason': f'{risk_score} security issues detected',
                    'issues': finding['issues']
                })

        return report

    def print_summary(self, report):
        """Print human-readable summary"""
        print("\n" + "="*80)
        print("MOLTBOOK SKILL SECURITY AUDIT")
        print("="*80)
        print(f"\nTotal skills scanned: {report['total_skills_scanned']}")
        print(f"Skills with issues: {report['skills_with_issues']}")
        print(f"Total issues found: {report['total_issues_found']}")

        print("\n" + "-"*80)
        print("ISSUES BY CATEGORY:")
        print("-"*80)
        for category, count in sorted(report['issues_by_category'].items(), key=lambda x: -x[1]):
            print(f"  {category:25} {count:>5} issues")

        if report['high_risk_skills']:
            print("\n" + "-"*80)
            print(f"HIGH-RISK SKILLS ({len(report['high_risk_skills'])}):")
            print("-"*80)
            for skill in report['high_risk_skills'][:10]:  # Top 10
                print(f"\n⚠️  {skill['skill']}")
                print(f"   Risk: {skill['risk']} - {skill['reason']}")
                for issue in skill['issues'][:3]:  # Show first 3 issues
                    print(f"   - {issue['description']}: {issue['match']}")

        print("\n" + "="*80)

if __name__ == "__main__":
    # Run the audit
    auditor = SkillAuditor('clawdhub-skills/skills')
    auditor.scan_all_skills()
    report = auditor.generate_report()
    auditor.print_summary(report)

    # Save full report
    with open('skill_audit_report.json', 'w') as f:
        json.dump(report, f, indent=2)
    print(f"\n✓ Full report saved to skill_audit_report.json")
