import os
import json
import uuid
import zipfile
import subprocess
import tempfile
import shutil
import re
import html
import urllib.request
import urllib.error
from io import BytesIO
from pathlib import Path
from datetime import datetime
from flask import Flask, request, jsonify, render_template, send_file, Response
from werkzeug.utils import secure_filename
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, KeepTogether
)
from reportlab.lib.enums import TA_CENTER

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['REPORTS_FOLDER'] = 'reports'

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(app.config['REPORTS_FOLDER'], exist_ok=True)

ALLOWED_EXTENSIONS = {'zip', 'py', 'js', 'ts', 'java', 'go', 'php', 'rb', 'c', 'cpp', 'cs'}
SEVERITY_ORDER = {'ERROR': 0, 'HIGH': 0, 'MEDIUM': 1, 'WARNING': 1, 'LOW': 2, 'INFO': 3, 'NOTE': 3}

OWASP_MAP = {
    'hardcoded_password': 'A07 - Identification & Authentication Failures',
    'hardcoded_bind_all_interfaces': 'A05 - Security Misconfiguration',
    'sql_injection': 'A03 - Injection',
    'exec': 'A03 - Injection',
    'subprocess_popen_with_shell_equals_true': 'A03 - Injection',
    'os.system': 'A03 - Injection',
    'eval': 'A03 - Injection',
    'xml': 'A05 - Security Misconfiguration',
    'ssl': 'A02 - Cryptographic Failures',
    'md5': 'A02 - Cryptographic Failures',
    'sha1': 'A02 - Cryptographic Failures',
    'random': 'A02 - Cryptographic Failures',
    'pickle': 'A08 - Software & Data Integrity Failures',
    'yaml_load': 'A08 - Software & Data Integrity Failures',
    'request': 'A10 - Server-Side Request Forgery',
    'open_redirect': 'A01 - Broken Access Control',
    'path_traversal': 'A01 - Broken Access Control',
    'jinja2': 'A03 - Injection',
    'assert': 'A05 - Security Misconfiguration',
    'debug': 'A05 - Security Misconfiguration',
    'flask_debug': 'A05 - Security Misconfiguration',
}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def map_owasp(test_id, test_name):
    combined = (test_id + test_name).lower()
    for key, category in OWASP_MAP.items():
        if key in combined:
            return category
    return 'A00 - Uncategorised'

def normalize_severity(sev):
    sev = sev.upper()
    if sev in ('ERROR', 'HIGH', 'CRITICAL'):
        return 'HIGH'
    elif sev in ('MEDIUM', 'WARNING', 'MODERATE'):
        return 'MEDIUM'
    elif sev in ('LOW',):
        return 'LOW'
    return 'INFO'

def check_tools():
    
    tools = {}
    for tool in ['bandit', 'semgrep', 'git']:
        try:
            r = subprocess.run([tool, '--version'], capture_output=True, timeout=5)
            tools[tool] = (r.returncode == 0)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            tools[tool] = False
    tools['secrets'] = True 
    return tools

def run_bandit(target_path):
    target_path = Path(target_path)
    findings = []
    try:
        result = subprocess.run(
            ['bandit', '-r', str(target_path), '-f', 'json', '-q', '--exit-zero'],
            capture_output=True, text=True, timeout=120
        )
        if result.stdout:
            data = json.loads(result.stdout)
            for issue in data.get('results', []):
                issue_path = Path(issue['filename'])
                try:
                    rel_path = str(issue_path.relative_to(target_path))
                except ValueError:
                    rel_path = issue_path.name
                findings.append({
                    'tool': 'bandit',
                    'file': rel_path,
                    'line': issue.get('line_number', 0),
                    'severity': normalize_severity(issue.get('issue_severity', 'LOW')),
                    'confidence': issue.get('issue_confidence', 'LOW').upper(),
                    'title': issue.get('test_id', '') + ': ' + issue.get('issue_text', ''),
                    'description': issue.get('issue_text', ''),
                    'test_id': issue.get('test_id', ''),
                    'owasp': map_owasp(issue.get('test_id', ''), issue.get('issue_text', '')),
                    'code': issue.get('code', '').strip(),
                    'more_info': issue.get('more_info', ''),
                    'suppressed': False,
                })
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as e:
        print(f"Bandit error: {e}")
    return findings

def run_semgrep(target_path):
    target_path = Path(target_path)
    findings = []
    try:
        result = subprocess.run(
            ['semgrep', '--config=auto', '--json', '--quiet', str(target_path)],
            capture_output=True, text=True, timeout=180
        )
        if result.stdout:
            data = json.loads(result.stdout)
            for issue in data.get('results', []):
                issue_path = Path(issue['path'])
                try:
                    rel_path = str(issue_path.relative_to(target_path))
                except ValueError:
                    rel_path = issue_path.name
                if rel_path.endswith('.py'):
                    continue  
                meta = issue.get('extra', {})
                sev = meta.get('severity', 'INFO')
                findings.append({
                    'tool': 'semgrep',
                    'file': rel_path,
                    'line': issue.get('start', {}).get('line', 0),
                    'severity': normalize_severity(sev),
                    'confidence': 'MEDIUM',
                    'title': issue.get('check_id', ''),
                    'description': meta.get('message', ''),
                    'test_id': issue.get('check_id', ''),
                    'owasp': map_owasp(issue.get('check_id', ''), meta.get('message', '')),
                    'code': meta.get('lines', '').strip(),
                    'more_info': meta.get('metadata', {}).get('references', [''])[0]
                              if meta.get('metadata', {}).get('references') else '',
                    'suppressed': False,
                })
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as e:
        print(f"Semgrep error: {e}")
    return findings

def scan_secrets(target_path):
    target_path = Path(target_path)
    findings = []
    patterns = {
        'AWS Access Key':      r'AKIA[0-9A-Z]{16}',
        'GitHub Token':        r'ghp_[a-zA-Z0-9]{36}',
        'Generic API Key':     r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']?([a-zA-Z0-9\-_]{20,})',
        'Hardcoded Password':  r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']([^"\']{6,})["\']',
        'Private Key':         r'-----BEGIN (RSA |EC )?PRIVATE KEY-----',
        'JWT Token':           r'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}',
        'Slack Token':         r'xox[baprs]-[a-zA-Z0-9\-]+',
        'Database URL':        r'(?i)(mysql|postgres|mongodb|redis):\/\/[^\s"\']+',
    }
    skip_exts = {'.pyc', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
                 '.pdf', '.zip', '.lock', '.sum', '.woff', '.woff2', '.ttf'}
    for fpath in target_path.rglob('*'):
        if not fpath.is_file() or fpath.suffix in skip_exts:
            continue
        try:
            content = fpath.read_text(errors='ignore')
            try:
                rel_path = str(fpath.relative_to(target_path))
            except ValueError:
                rel_path = fpath.name
            for pattern_name, pattern in patterns.items():
                for m in re.finditer(pattern, content):
                    line_num = content[:m.start()].count('\n') + 1
                    lines = content.splitlines()
                    code_line = lines[line_num - 1].strip() if line_num <= len(lines) else ''
                    display_code = re.sub(r'["\'][^"\']{6,}["\']', '"[REDACTED]"', code_line)
                    findings.append({
                        'tool': 'secrets',
                        'file': rel_path,
                        'line': line_num,
                        'severity': 'HIGH',
                        'confidence': 'HIGH',
                        'title': f'Potential secret: {pattern_name}',
                        'description': f'Possible {pattern_name} found in source code. '
                                       'Secrets should never be hardcoded.',
                        'test_id': 'SECRET_DETECT',
                        'owasp': 'A07 - Identification & Authentication Failures',
                        'code': display_code,
                        'more_info': 'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/',
                        'suppressed': False,
                    })
        except Exception:
            continue
    return findings

def scan_dependencies(target_path):
    target_path = Path(target_path)
    queries = [] 

    for req_file in target_path.rglob('requirements*.txt'):
        try:
            rel_base = str(req_file.relative_to(target_path))
        except ValueError:
            rel_base = req_file.name
        try:
            for raw_line in req_file.read_text(errors='ignore').splitlines():
                line = raw_line.strip()
                if not line or line.startswith('#') or line.startswith('-'):
                    continue
                m = re.match(r'^([A-Za-z0-9_\-\.]+)\s*[=<>!~]+\s*([A-Za-z0-9_\.\-]+)', line)
                if m:
                    queries.append((m.group(1), m.group(2), 'PyPI', rel_base, line))
        except Exception:
            pass

 
    for pkg_file in target_path.rglob('package.json'):
        if 'node_modules' in str(pkg_file).replace('\\', '/'):
            continue
        try:
            rel_base = str(pkg_file.relative_to(target_path))
        except ValueError:
            rel_base = pkg_file.name
        try:
            pkg_data = json.loads(pkg_file.read_text(errors='ignore'))
            all_deps = {**pkg_data.get('dependencies', {}),
                        **pkg_data.get('devDependencies', {})}
            for pkg, ver_range in all_deps.items():
                ver = re.sub(r'[^0-9\.]', '', ver_range).strip('.')
                if ver:
                    queries.append((pkg, ver, 'npm', rel_base,
                                    f'"{pkg}": "{ver_range}"'))
        except Exception:
            pass

    if not queries:
        return []

    if len(queries) > 100:
        print(f"[WARNING] scan_dependencies: found {len(queries)} packages but the OSV batch "
              f"API is capped at 100. Only the first 100 packages will be checked.")
    queries = queries[:100]

    batch_payload = json.dumps({
        "queries": [
            {"version": ver, "package": {"name": pkg, "ecosystem": eco}}
            for pkg, ver, eco, _, _ in queries
        ]
    }).encode()

    findings = []
    try:
        req_obj = urllib.request.Request(
            'https://api.osv.dev/v1/querybatch',
            data=batch_payload,
            headers={'Content-Type': 'application/json'},
            method='POST'
        )
        with urllib.request.urlopen(req_obj, timeout=20) as resp:
            result = json.loads(resp.read())

        for i, res_item in enumerate(result.get('results', [])):
            vulns = res_item.get('vulns', [])
            if not vulns:
                continue
            pkg, ver, eco, rel_file, code_line = queries[i]
            for v in vulns:
                sev = 'MEDIUM'
                for s_entry in v.get('severity', []):
                    score_str = str(s_entry.get('score', ''))
                    try:
                        nums = re.findall(r'[\d.]+', score_str)
                        if nums:
                            score = float(nums[0])
                            if score >= 7.0:
                                sev = 'HIGH'
                            elif score >= 4.0:
                                sev = 'MEDIUM'
                            else:
                                sev = 'LOW'
                    except Exception:
                        pass
                    if any(k in score_str.upper() for k in ('CRITICAL', 'HIGH')):
                        sev = 'HIGH'
                findings.append({
                    'tool': 'sca',
                    'file': rel_file,
                    'line': 0,
                    'severity': sev,
                    'confidence': 'HIGH',
                    'title': f'{pkg}@{ver}: {v.get("id", "CVE")}',
                    'description': v.get('summary', f'Known vulnerability in {pkg} {ver}.'),
                    'test_id': v.get('id', 'CVE'),
                    'owasp': 'A06 - Vulnerable & Outdated Components',
                    'code': code_line,
                    'more_info': f'https://osv.dev/vulnerability/{v.get("id", "")}',
                    'suppressed': False,
                })
    except Exception as e:
        print(f"SCA (OSV.dev) error: {e}")

    return findings

def build_file_tree(findings):
    tree = {}
    for f in findings:
        if f.get('suppressed'):
            continue
        fname = f.get('file', 'unknown')
        if fname not in tree:
            tree[fname] = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0, 'total': 0}
        sev = f.get('severity', 'INFO')
        tree[fname][sev] = tree[fname].get(sev, 0) + 1
        tree[fname]['total'] += 1
    return tree

def build_summary(findings):
    active = [f for f in findings if not f.get('suppressed')]
    severity_counts = {'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    owasp_counts = {}
    files_affected = set()
    for f in active:
        sev = f.get('severity', 'INFO')
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        owasp = f.get('owasp', 'Uncategorised')
        owasp_counts[owasp] = owasp_counts.get(owasp, 0) + 1
        files_affected.add(f.get('file', ''))
    return {
        'total': len(active),
        'severity_counts': severity_counts,
        'owasp_counts': owasp_counts,
        'files_affected': len(files_affected),
        'risk_score': min(100, severity_counts['HIGH'] * 10 +
                         severity_counts['MEDIUM'] * 3 + severity_counts['LOW']),
    }

def generate_html_report(report):
    s = report['summary']
    findings = report['findings']
    scan_id = report['scan_id']
    filename = html.escape(report['filename'])
    timestamp = report.get('timestamp', datetime.now().isoformat())[:19].replace('T', ' ')

    rows = ''
    for f in findings:
        if f.get('suppressed'):
            continue
        sev = f['severity'].lower()
        
        desc_escaped   = html.escape(f.get('description', ''))
        code_escaped   = html.escape(f.get('code', ''))
        test_id_esc    = html.escape(f.get('test_id', ''))
        file_esc       = html.escape(f.get('file', ''))
        owasp_esc      = html.escape(f.get('owasp', ''))
        more_info_esc  = html.escape(f.get('more_info', ''))
        code_block = f'<pre class="code">{code_escaped}</pre>' if f.get('code') else ''
        ref = (f'<p class="ref"><a href="{more_info_esc}" target="_blank">'
               f'{more_info_esc}</a></p>') if f.get('more_info') else ''
        short = desc_escaped[:90] + ('…' if len(desc_escaped) > 90 else '')
        rows += f'''<div class="card {sev}">
  <div class="card-head">
    <span class="badge {sev}">{html.escape(f["severity"])}</span>
    <span class="tid">{test_id_esc}</span>
    <span class="desc-short">{short}</span>
    <span class="file-loc">{file_esc}:{f["line"]}</span>
    <span class="tool-badge tb-{html.escape(f["tool"])}">{html.escape(f["tool"])}</span>
  </div>
  <div class="card-body">
    <p class="full-desc">{desc_escaped}</p>
    <span class="owasp-tag">{owasp_esc}</span>
    {code_block}{ref}
    <p class="conf-meta">confidence: {html.escape(f["confidence"])}</p>
  </div>
</div>'''

    suppressed_count = len([f for f in findings if f.get('suppressed')])
    active_count = len(findings) - suppressed_count

    return f'''<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Sentri Report — {filename}</title>
<style>
*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:system-ui,-apple-system,sans-serif;background:#0a0d12;color:#c8d4e0;padding:40px 32px;line-height:1.5}}
a{{color:#0099ff}}
.header{{border-bottom:1px solid #1e2530;padding-bottom:24px;margin-bottom:32px}}
.logo{{display:flex;align-items:center;gap:10px;margin-bottom:12px}}
.logo-icon{{width:30px;height:30px;border:1.5px solid rgba(0,212,170,.4);border-radius:8px;display:flex;align-items:center;justify-content:center}}
.logo-name{{font-family:monospace;font-size:18px;font-weight:700;color:#fff;letter-spacing:1px;text-transform:uppercase}}
.logo-name span{{color:#00d4aa}}
h1{{font-size:18px;color:#fff;margin-bottom:4px}}
.meta{{color:#5a6a7a;font-size:13px;font-family:monospace}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:32px}}
.c{{background:#0f1318;border:1px solid #1e2530;border-radius:8px;padding:14px 20px;min-width:100px}}
.c .l{{font-size:10px;color:#5a6a7a;text-transform:uppercase;letter-spacing:.05em;margin-bottom:6px;font-family:monospace}}
.c .v{{font-size:26px;font-weight:700;color:#fff;font-family:monospace}}
.c.high .v{{color:#ff4d6a}}.c.medium .v{{color:#ffaa00}}.c.low .v{{color:#4db8ff}}
h2{{color:#fff;font-size:14px;margin:0 0 14px;font-family:monospace;text-transform:uppercase;letter-spacing:.05em}}
.card{{background:#0f1318;border:1px solid #1e2530;border-radius:6px;margin-bottom:8px;overflow:hidden}}
.card.high{{border-left:3px solid #ff4d6a}}.card.medium{{border-left:3px solid #ffaa00}}
.card.low{{border-left:3px solid #4db8ff}}.card.info{{border-left:3px solid #7c8fa0}}
.card-head{{display:flex;align-items:center;gap:10px;padding:12px 16px;flex-wrap:wrap}}
.badge{{font-family:monospace;font-size:10px;font-weight:700;padding:2px 7px;border-radius:3px;text-transform:uppercase;flex-shrink:0}}
.badge.high{{background:rgba(255,77,106,.15);color:#ff4d6a}}.badge.medium{{background:rgba(255,170,0,.15);color:#ffaa00}}
.badge.low{{background:rgba(77,184,255,.15);color:#4db8ff}}.badge.info{{background:rgba(124,143,160,.15);color:#7c8fa0}}
.tid{{font-family:monospace;font-size:11px;color:#5a6a7a;flex-shrink:0}}
.desc-short{{flex:1;font-size:13px;color:#c8d4e0}}
.file-loc{{font-family:monospace;font-size:11px;color:#0099ff;flex-shrink:0}}
.tool-badge{{font-family:monospace;font-size:10px;border:1px solid #1e2530;padding:1px 6px;border-radius:3px;flex-shrink:0}}
.tb-bandit{{color:#f59e0b}}.tb-semgrep{{color:#a78bfa}}.tb-secrets{{color:#f87171}}.tb-sca{{color:#fb923c}}
.card-body{{padding:12px 16px;border-top:1px solid #1e2530}}
.full-desc{{font-size:13px;margin-bottom:10px}}
.owasp-tag{{display:inline-block;background:rgba(0,212,170,.08);color:#00d4aa;font-size:10px;padding:2px 8px;border-radius:3px;font-family:monospace;margin-bottom:10px}}
pre.code{{background:#070a0f;border:1px solid #1e2530;border-radius:4px;padding:10px 14px;font-size:12px;color:#e8c282;overflow-x:auto;margin:10px 0;white-space:pre-wrap;word-break:break-all}}
.ref{{font-size:12px;margin-top:8px}}.conf-meta{{font-family:monospace;font-size:11px;color:#5a6a7a;margin-top:8px}}
.footer{{border-top:1px solid #1e2530;margin-top:32px;padding-top:16px;color:#5a6a7a;font-size:12px;font-family:monospace}}
</style>
</head>
<body>
<div class="header">
  <div class="logo">
    <div class="logo-icon">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
        <circle cx="12" cy="12" r="9" stroke="#00d4aa" stroke-width="1.2" stroke-opacity=".35"/>
        <circle cx="12" cy="12" r="5.5" stroke="#00d4aa" stroke-width="1.4" stroke-opacity=".65"/>
        <circle cx="12" cy="12" r="2.2" fill="#00d4aa"/>
        <line x1="12" y1="1.5" x2="12" y2="4" stroke="#00d4aa" stroke-width="1.4" stroke-linecap="round" stroke-opacity=".7"/>
        <line x1="12" y1="20" x2="12" y2="22.5" stroke="#00d4aa" stroke-width="1.4" stroke-linecap="round" stroke-opacity=".7"/>
        <line x1="1.5" y1="12" x2="4" y2="12" stroke="#00d4aa" stroke-width="1.4" stroke-linecap="round" stroke-opacity=".7"/>
        <line x1="20" y1="12" x2="22.5" y2="12" stroke="#00d4aa" stroke-width="1.4" stroke-linecap="round" stroke-opacity=".7"/>
      </svg>
    </div>
    <div class="logo-name">SENTR<span>I</span></div>
  </div>
  <h1>Security Scan Report — {filename}</h1>
  <p class="meta">Scan ID: {scan_id}&nbsp;&nbsp;·&nbsp;&nbsp;{timestamp}</p>
</div>
<div class="cards">
  <div class="c"><div class="l">Total Issues</div><div class="v">{s["total"]}</div></div>
  <div class="c high"><div class="l">High</div><div class="v">{s["severity_counts"]["HIGH"]}</div></div>
  <div class="c medium"><div class="l">Medium</div><div class="v">{s["severity_counts"]["MEDIUM"]}</div></div>
  <div class="c low"><div class="l">Low</div><div class="v">{s["severity_counts"]["LOW"]}</div></div>
  <div class="c"><div class="l">Files Affected</div><div class="v">{s["files_affected"]}</div></div>
  <div class="c"><div class="l">Risk Score</div><div class="v">{s["risk_score"]}<span style="font-size:14px;color:#5a6a7a">/100</span></div></div>
</div>
<h2>Findings ({active_count} active · {suppressed_count} suppressed)</h2>
{rows}
<div class="footer">Generated by Sentri v1.0 — Multi-Engine Security Code Analyzer</div>
</body></html>'''

# Core scan logic

# PDF report generator

_PDF_BRAND  = colors.HexColor('#00d4aa')
_PDF_HIGH   = colors.HexColor('#ff4d6a')
_PDF_MEDIUM = colors.HexColor('#ffaa00')
_PDF_LOW    = colors.HexColor('#4db8ff')
_PDF_INFO   = colors.HexColor('#7c8fa0')
_PDF_SEV    = {'HIGH': _PDF_HIGH, 'MEDIUM': _PDF_MEDIUM, 'LOW': _PDF_LOW, 'INFO': _PDF_INFO}

def generate_pdf_report(report):
    buffer = BytesIO()
    s         = report['summary']
    findings  = report['findings']
    scan_id   = report['scan_id']
    filename  = report['filename']
    timestamp = report.get('timestamp', '')[:19].replace('T', ' ')

    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2*cm, bottomMargin=2*cm
    )

    def ps(name, **kw):
        return ParagraphStyle(name, **kw)

    st_logo  = ps('logo',  fontSize=22, fontName='Helvetica-Bold', textColor=_PDF_BRAND, spaceAfter=2)
    st_title = ps('title', fontSize=14, fontName='Helvetica-Bold', textColor=colors.HexColor('#111'), spaceAfter=2)
    st_sub   = ps('sub',   fontSize=9,  fontName='Helvetica',      textColor=colors.HexColor('#666'), spaceAfter=0)
    st_h2    = ps('h2',    fontSize=11, fontName='Helvetica-Bold', textColor=colors.HexColor('#111'), spaceBefore=14, spaceAfter=6)
    st_body  = ps('body',  fontSize=9,  fontName='Helvetica',      textColor=colors.HexColor('#333'), leading=13, spaceAfter=4)
    st_code  = ps('code',  fontSize=8,  fontName='Courier',        textColor=colors.HexColor('#555'),
                  backColor=colors.HexColor('#f4f4f4'), leading=11, spaceAfter=4, leftIndent=6, borderPad=3)
    st_owasp = ps('owasp', fontSize=8,  fontName='Helvetica',      textColor=_PDF_BRAND, spaceAfter=2)
    st_meta  = ps('meta',  fontSize=8,  fontName='Helvetica',      textColor=colors.HexColor('#999'), spaceAfter=0)
    st_ref   = ps('ref',   fontSize=8,  fontName='Helvetica',      textColor=colors.blue, spaceAfter=2)
    st_foot  = ps('foot',  fontSize=8,  fontName='Helvetica',      textColor=colors.HexColor('#aaa'), alignment=TA_CENTER)

    active_findings  = [f for f in findings if not f.get('suppressed')]
    suppressed_count = len(findings) - len(active_findings)
    hr = HRFlowable(width='100%', thickness=0.5, color=colors.HexColor('#ddd'))

    elems = []

    # Header
    elems.append(Paragraph('SENTRI', st_logo))
    elems.append(Paragraph(f'Security Scan Report — {filename}', st_title))
    elems.append(Paragraph(f'Scan ID: {scan_id}   ·   {timestamp}', st_sub))
    elems.append(Spacer(1, 10))
    elems.append(hr)
    elems.append(Spacer(1, 10))

    # Summary table
    sum_data = [
        ['Total Issues', 'High', 'Medium', 'Low', 'Files Affected', 'Risk Score'],
        [
            str(s['total']),
            str(s['severity_counts']['HIGH']),
            str(s['severity_counts']['MEDIUM']),
            str(s['severity_counts']['LOW']),
            str(s['files_affected']),
            f"{s['risk_score']}/100",
        ]
    ]
    sum_tbl = Table(sum_data, colWidths=[2.7*cm] * 6)
    sum_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (-1, 0), colors.HexColor('#f0f0f0')),
        ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 0), (-1, 0), 8),
        ('FONTNAME',      (0, 1), (-1, 1), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 1), (-1, 1), 16),
        ('TEXTCOLOR',     (1, 1), (1, 1), _PDF_HIGH),
        ('TEXTCOLOR',     (2, 1), (2, 1), _PDF_MEDIUM),
        ('TEXTCOLOR',     (3, 1), (3, 1), _PDF_LOW),
        ('TEXTCOLOR',     (5, 1), (5, 1), _PDF_BRAND),
        ('ALIGN',         (0, 0), (-1, -1), 'CENTER'),
        ('VALIGN',        (0, 0), (-1, -1), 'MIDDLE'),
        ('BOX',           (0, 0), (-1, -1), 0.5, colors.HexColor('#ddd')),
        ('INNERGRID',     (0, 0), (-1, -1), 0.5, colors.HexColor('#ddd')),
        ('TOPPADDING',    (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))
    elems.append(sum_tbl)
    elems.append(Spacer(1, 14))
    elems.append(Paragraph(
        f'Findings — {len(active_findings)} active · {suppressed_count} suppressed', st_h2
    ))

    # Findings
    for f in findings:
        if f.get('suppressed'):
            continue
        sev       = f.get('severity', 'INFO')
        sev_color = _PDF_SEV.get(sev, _PDF_INFO)
        title     = (f.get('title') or f.get('description', ''))[:110]
        file_loc  = f"{f.get('file', '')}:{f.get('line', 0)}"
        desc      = f.get('description', '')
        owasp     = f.get('owasp', '')
        code      = f.get('code', '')
        more_info = f.get('more_info', '')
        conf      = f.get('confidence', '')
        tool      = f.get('tool', '')
        test_id   = f.get('test_id', '')

        hdr_data = [[
            Paragraph(f'<b>{sev}</b>',
                ps('shdr', fontSize=8, fontName='Helvetica-Bold', textColor=sev_color)),
            Paragraph(f'<font color="#888">{test_id}</font>',
                ps('tid2', fontSize=8, fontName='Helvetica')),
            Paragraph(title,
                ps('ftitle', fontSize=9, fontName='Helvetica-Bold')),
            Paragraph(f'<font color="#0099ff">{file_loc}</font>',
                ps('floc', fontSize=8, fontName='Helvetica', alignment=2)),
        ]]
        hdr_tbl = Table(hdr_data, colWidths=[1.2*cm, 2.2*cm, 9.5*cm, 3.5*cm])
        hdr_tbl.setStyle(TableStyle([
            ('BACKGROUND',    (0, 0), (-1, -1), colors.HexColor('#f8f8f8')),
            ('LINEBELOW',     (0, 0), (-1, -1), 2,   sev_color),
            ('VALIGN',        (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING',    (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ('LEFTPADDING',   (0, 0), (-1, -1), 6),
        ]))

        parts = [hdr_tbl]
        if desc:
            parts.append(Paragraph(desc, st_body))
        if owasp:
            parts.append(Paragraph(f'⬡  {owasp}', st_owasp))
        if code:
            safe = code[:400].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            parts.append(Paragraph(safe, st_code))
        if more_info:
            sl = more_info.replace('&', '&amp;')
            parts.append(Paragraph(f'<link href="{sl}">{sl}</link>', st_ref))
        parts.append(Paragraph(f'Confidence: {conf}   |   Tool: {tool}', st_meta))
        parts.append(Spacer(1, 8))
        elems.append(KeepTogether(parts))

    # Footer
    elems.append(Spacer(1, 6))
    elems.append(hr)
    elems.append(Spacer(1, 6))
    elems.append(Paragraph(
        'Generated by Sentri v1.0 — Multi-Engine Security Code Analyzer', st_foot
    ))

    doc.build(elems)
    buffer.seek(0)
    return buffer

def _execute_scan(target_path, filename, source):
    scan_id = str(uuid.uuid4())[:8]
    findings = []
    findings += run_bandit(target_path)
    findings += run_semgrep(target_path)
    findings += scan_secrets(target_path)
    findings += scan_dependencies(target_path)
    findings.sort(key=lambda x: SEVERITY_ORDER.get(x['severity'], 99))

    summary = build_summary(findings)
    file_tree = build_file_tree(findings)

    report = {
        'scan_id': scan_id,
        'filename': filename,
        'source': source,
        'timestamp': datetime.now().isoformat(),
        'findings': findings,
        'summary': summary,
        'file_tree': file_tree,
    }
    Path(app.config['REPORTS_FOLDER'], f'{scan_id}.json').write_text(
        json.dumps(report, indent=2)
    )
    return report

# Routes

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/tools/status')
def tools_status():
    return jsonify(check_tools())

@app.route('/history')
def history():
    reports_dir = Path(app.config['REPORTS_FOLDER'])
    scans = []
    for f in sorted(reports_dir.glob('*.json'),
                    key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            data = json.loads(f.read_text())
            scans.append({
                'scan_id': data['scan_id'],
                'filename': data['filename'],
                'summary':  data['summary'],
                'timestamp': datetime.fromtimestamp(
                    f.stat().st_mtime).strftime('%b %d, %Y  %H:%M'),
                'source': data.get('source', 'upload'),
            })
        except Exception:
            continue
    return jsonify(scans)

@app.route('/report/<scan_id>')
def get_report(scan_id):
    if not re.match(r'^[a-f0-9]{8}$', scan_id):
        return jsonify({'error': 'Invalid scan ID'}), 400
    report_path = Path(app.config['REPORTS_FOLDER']) / f'{scan_id}.json'
    if not report_path.exists():
        return jsonify({'error': 'Report not found'}), 404
    return jsonify(json.loads(report_path.read_text()))

@app.route('/report/<scan_id>/download')
def download_report(scan_id):
    if not re.match(r'^[a-f0-9]{8}$', scan_id):
        return jsonify({'error': 'Invalid scan ID'}), 400
    report_path = Path(app.config['REPORTS_FOLDER']) / f'{scan_id}.json'
    if not report_path.exists():
        return jsonify({'error': 'Report not found'}), 404
    return send_file(str(report_path), as_attachment=True,
                     download_name=f'sentri-{scan_id}.json')

@app.route('/report/<scan_id>/html')
def download_html_report(scan_id):
    if not re.match(r'^[a-f0-9]{8}$', scan_id):
        return jsonify({'error': 'Invalid scan ID'}), 400
    report_path = Path(app.config['REPORTS_FOLDER']) / f'{scan_id}.json'
    if not report_path.exists():
        return jsonify({'error': 'Report not found'}), 404
    report = json.loads(report_path.read_text())
    report_html = generate_html_report(report)
    return Response(
        report_html, mimetype='text/html',
        headers={'Content-Disposition':
                 f'attachment; filename=sentri-report-{scan_id}.html'}
    )

@app.route('/report/<scan_id>/pdf')
def download_pdf_report(scan_id):
    if not re.match(r'^[a-f0-9]{8}$', scan_id):
        return jsonify({'error': 'Invalid scan ID'}), 400
    report_path = Path(app.config['REPORTS_FOLDER']) / f'{scan_id}.json'
    if not report_path.exists():
        return jsonify({'error': 'Report not found'}), 404
    report = json.loads(report_path.read_text())
    pdf_buffer = generate_pdf_report(report)
    return Response(
        pdf_buffer.read(),
        mimetype='application/pdf',
        headers={'Content-Disposition':
                 f'attachment; filename=sentri-report-{scan_id}.pdf'}
    )

@app.route('/report/<scan_id>/suppress', methods=['POST'])
def suppress_finding(scan_id):
    if not re.match(r'^[a-f0-9]{8}$', scan_id):
        return jsonify({'error': 'Invalid scan ID'}), 400
    report_path = Path(app.config['REPORTS_FOLDER']) / f'{scan_id}.json'
    if not report_path.exists():
        return jsonify({'error': 'Report not found'}), 404
    body = request.get_json(force=True) or {}
    idx = body.get('index')
    if idx is None:
        return jsonify({'error': 'Finding index required'}), 400
    report = json.loads(report_path.read_text())
    if not (0 <= idx < len(report['findings'])):
        return jsonify({'error': 'Invalid index'}), 400
    report['findings'][idx]['suppressed'] = not report['findings'][idx].get('suppressed', False)
    report['summary']   = build_summary(report['findings'])
    report['file_tree'] = build_file_tree(report['findings'])
    report_path.write_text(json.dumps(report, indent=2))
    return jsonify({
        'suppressed': report['findings'][idx]['suppressed'],
        'summary':    report['summary'],
        'file_tree':  report['file_tree'],
    })

@app.route('/report/<scan_id>', methods=['DELETE'])
def delete_report(scan_id):
    if not re.match(r'^[a-f0-9]{8}$', scan_id):
        return jsonify({'error': 'Invalid scan ID'}), 400
    report_path = Path(app.config['REPORTS_FOLDER']) / f'{scan_id}.json'
    if report_path.exists():
        report_path.unlink()
    return jsonify({'ok': True})

@app.route('/scan', methods=['POST'])
def scan():
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    file = request.files['file']
    if not file.filename or not allowed_file(file.filename):
        return jsonify({'error': 'Invalid file type. Upload a .zip or source file.'}), 400
    work_dir = Path(tempfile.mkdtemp())
    try:
        filename = secure_filename(file.filename)
        saved = work_dir / filename
        file.save(str(saved))
        if filename.endswith('.zip'):
            target = work_dir / 'src'
            target.mkdir()
            with zipfile.ZipFile(saved, 'r') as z:
                z.extractall(target)
        else:
            target = work_dir
        report = _execute_scan(target, filename, 'upload')
        return jsonify(report)
    except zipfile.BadZipFile:
        return jsonify({'error': 'Invalid or corrupted ZIP file.'}), 400
    except Exception as e:
        return jsonify({'error': f'Scan failed: {str(e)}'}), 500
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

@app.route('/scan/url', methods=['POST'])
def scan_url():
    body = request.get_json(force=True) or {}
    url = body.get('url', '').strip()
    if not url:
        return jsonify({'error': 'No URL provided'}), 400
    if not re.match(r'https://(github\.com|gitlab\.com)/[\w\-\.]+/[\w\-\.]+', url):
        return jsonify({'error': 'Only GitHub and GitLab HTTPS repository URLs are supported.'}), 400
        
    if re.search(r'[;|&`$<>(){}\[\]\\!]', url):
        return jsonify({'error': 'URL contains invalid characters.'}), 400
    try:
        subprocess.run(['git', '--version'], capture_output=True, check=True, timeout=5)
    except Exception:
        return jsonify({'error': 'git is not installed or not in PATH.'}), 500
    work_dir = Path(tempfile.mkdtemp())
    try:
        clone_dir = work_dir / 'repo'
        result = subprocess.run(
            ['git', 'clone', '--depth=1', url, str(clone_dir)],
            capture_output=True, text=True, timeout=120
        )
        if result.returncode != 0:
            return jsonify({'error': f'Clone failed: {result.stderr.strip()[:300]}'}), 400
        repo_name = url.rstrip('/').split('/')[-1].replace('.git', '')
        report = _execute_scan(clone_dir, repo_name, 'url')
        return jsonify(report)
    except subprocess.TimeoutExpired:
        return jsonify({'error': 'Repository clone timed out (120s). Try a smaller repo.'}), 400
    except Exception as e:
        return jsonify({'error': f'URL scan failed: {str(e)}'}), 500
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

if __name__ == '__main__':
    app.run()
