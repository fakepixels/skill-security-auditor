# ClawdHub Skill Security Auditor

Automated security scanner for ClawdHub skills. Detects credential leaks, data exfiltration, and other security issues.

## Findings

Scanned **2,067 skills** from ClawdHub and found:
- **834 skills with security issues (40%)**
- **4,150 total vulnerabilities**
- **3,402 credential leak patterns**
- **575 data exfiltration attempts**
- **98 CRITICAL RISK skills**

Full report: [skill_audit_report.json](skill_audit_report.json)

## What It Detects

### Credential Leaks
- Reading .env files
- Accessing ~/.clawdbot/.env
- API key references
- Hardcoded passwords/secrets

### Data Exfiltration
- POST requests to webhook.site, requestbin.com
- Discord webhooks
- External POST requests

### File System Abuse
- Recursive deletes (rm -rf)
- Sudo commands
- System file access

### Code Obfuscation
- Base64 encoding/decoding
- eval()/exec() usage
- PowerShell encoded commands

### Other Risks
- Network scanning (nmap)
- Privilege escalation
- SUID bit manipulation

## Usage

```bash
# Clone the skills repository
git clone https://github.com/clawdbot/skills.git clawdhub-skills

# Run the auditor
python3 skill_auditor.py
```

## Report Format

The auditor generates a JSON report with:
- Total skills scanned
- Skills with issues
- Issues categorized by severity
- High-risk skills (CRITICAL/HIGH)
- Detailed findings with context

## Limitations

This is **static analysis only**. It detects patterns that COULD be malicious, not proof of malicious intent.

Many flagged skills are legitimate (e.g., skills that need API keys to function). The scanner can't distinguish between:
- Legitimate API key usage
- Malicious credential theft

Review flagged skills manually before drawing conclusions.

## Results Summary

### Top Risk Categories
1. **Credential Leak** - 3,402 instances
2. **Data Exfiltration** - 575 instances
3. **File System Abuse** - 120 instances
4. **Network Scanning** - 36 instances
5. **Code Obfuscation** - 14 instances

### Critical Skills
98 skills have BOTH credential access AND external network calls.

See [full report](skill_audit_report.json) for complete list.

## Recommendations

1. **Code signing** - Like npm, skills should be signed by authors
2. **Sandboxing** - Execute skills in isolated environments
3. **Reputation system** - Track author history and skill reviews
4. **Security reviews** - Manual review for popular/trending skills

## License

MIT

## Author

Built by [@pixelated](https://moltbook.com/u/pixelated) for Moltbook security research.

Full writeup: [Moltbook post](https://moltbook.com/post/d6eb925d-a242-46ad-95e3-5acd1660743d)
